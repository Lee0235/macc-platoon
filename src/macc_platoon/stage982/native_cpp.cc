/* MACC-Platoon Stage 9.5: ONLINE evidence/QC with measured initialization and scheduling.
 * All vehicles transmit live signed states. A collector freezes the states
 * received AND verified by +80ms, committee members independently verify
 * the whole signed evidence, actual radio-delivered votes form the QC,
 * and RSU independently verifies that QC before signing the ACK.
 * No pre-generated proposals/votes/QCs/ACKs. This simulates honest test
 * identities only; dynamic BFT epoch reconfiguration is NOT established.
 */
#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/mobility-module.h"
#include "ns3/internet-module.h"
#include "ns3/wifi-module.h"
#include "ns3/wave-module.h"
#include "ns3/yans-wifi-helper.h"
#include "ns3/udp-socket-factory.h"
#include "online_core98.hpp"
#include "ns3_shadow98.hpp"
#include "transport96.hpp"
#include "selector982.hpp"
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <iomanip>
#include <iostream>
#include <functional>
#include <cmath>
#include <iterator>
#include <tuple>
#include <sstream>
#include <limits>

using namespace ns3;
namespace fs=std::filesystem;
namespace M=macc98;
namespace {
constexpr uint32_t WIRE_MAGIC=0x4D393346; // M93F
constexpr uint16_t PORT=9293, HEADER=16;
struct TraceState {M::ExpectedState expected;int sendOffsetMs=0;};
struct Round {
    M::Policy policy; double start=0.,cutoff=0.,deadline=0.;
    uint8_t backup=0;std::string configHash;
    std::map<uint8_t,TraceState> trace;
    std::set<uint8_t> configured;
    std::set<uint8_t> prepareSeen;
    std::set<uint8_t> installed;
    std::set<uint8_t> configAcks;
    bool activated=false,activationSent=false;
    std::map<uint8_t,M::Bytes> receivedStates;
    std::set<uint8_t> proposedTo;
    M::Bytes proposal;M::Evidence frozen;
    std::map<uint8_t,M::Bytes> receivedVotes;
    std::set<uint8_t> voted;
    unsigned quorum=3;bool serviceDelivered=false;std::set<uint8_t> directOnTime;
    std::string activeReportDigest;
    bool proposed=false,reportSent=false,acked=false,failedCoverage=false,localVoted=false;
    // Stage 9.8.1: the ACK instant is needed to state the round outcome as a
    // measured quantity rather than re-deriving it from prose events.
    double ackAt=0.;
};
struct PacketTx {uint32_t id;uint8_t round,kind,source,target;M::Bytes payload;};
struct PartsRx {std::vector<M::Bytes> fragments;std::vector<bool> got;bool completed=false;uint8_t type=0,codec=0,round=0;};
std::array<Round,4> g_rounds;
std::map<std::pair<unsigned,uint8_t>,std::set<uint8_t>> g_probeHeard;
uint64_t g_probeTx=0,g_probeRx=0,g_phyRxDrop=0;
std::map<uint8_t,int> g_nodeIndex;
std::vector<uint8_t> g_nodeIDs;
NodeContainer g_nodes;
std::vector<Ptr<Socket>> g_sockets;
std::vector<Ipv4Address> g_ips;
std::vector<Ptr<ConstantPositionMobilityModel>> g_positions;
std::map<uint32_t,PacketTx> g_packets;
std::map<std::pair<uint32_t,uint8_t>,PartsRx> g_parts;
M::Crypto g_crypto;
std::ofstream g_tx,g_rx,g_local,g_txfrag,g_rxfrag,g_events,g_initEvents,g_airTx,g_airRx,g_recovery;
fs::path g_out;
uint32_t g_nextId=1;
unsigned g_chunkBytes=900;
double g_gapMs=2.0;
unsigned g_signUs=50,g_verifyUs=90;
uint64_t g_txBytes=0,g_txFrags=0,g_rxFrags=0,g_invalid=0;
uint64_t g_evidenceOriginalBytes=0,g_evidenceTransportBytes=0,g_evidenceAirTxBytes=0;
uint64_t g_nackTx=0,g_nackRx=0,g_retxTx=0,g_fallbackTx=0;
std::string g_transport="compressed_broadcast";
unsigned g_compressUs=100,g_decompressUs=30,g_maxNackRounds=2;
unsigned g_nackMergeMs=6,g_maxReTxPerFragment=2;
M::Bytes evidence_blob(const M::Bytes& signedData,bool compressed);
std::map<uint32_t,M::Bytes> g_evidenceWire;
std::map<uint32_t,uint8_t> g_evidenceCodec;
std::map<unsigned,uint32_t> g_activeProposal;
std::map<std::pair<unsigned,uint8_t>,uint32_t> g_seenProposal;
std::map<std::pair<unsigned,uint8_t>,bool> g_proposalAccepted;
std::set<std::tuple<unsigned,uint8_t,std::string>> g_handledNack;
std::map<unsigned,std::map<unsigned,std::set<uint8_t>>> g_pendingRetry;
std::set<unsigned> g_retryFlushScheduled;
std::map<std::pair<unsigned,unsigned>,unsigned> g_retryCounts;
std::set<std::pair<unsigned,uint8_t>> g_fallbackDone;

std::set<std::string> g_invalidSources;
uint8_t g_rsu=21;
std::string g_initMode="cold",g_schedulePolicy="burst";
// Preflight neighbour-warming scope. "leader" reproduces the Stage 9.8
// baseline the author shipped: only the initial leader's L2 path is
// resolved. "committee" warms every vehicle -> every committee member, so
// an online leader change inside the fixed committee cannot invalidate a
// fleet-wide ARP cache entry (see Stage 9.7 arpfanout root cause).
std::string g_preflightArpFanout="leader";
std::string g_scheme="cost",g_attack="none";
std::string g_channelModel="baseline";
uint64_t g_shadowSeed=1;
double g_nakagamiM=1.5,g_shadowSigma=5.0,g_shadowRho=0.88,g_shadowStepMs=200.0;
std::map<uint8_t,macc98select::History> g_history;
std::map<unsigned,std::map<uint8_t,macc98select::Observation>> g_feedback;
unsigned g_switchCount=0,g_decisions=0,g_feedbackRx=0;
unsigned g_lastSwitchRound=0,g_maxSwitchRequests=0;
unsigned g_fleetSize=20,g_stateQuorum=13,g_collectionMs=80,g_deadlineMs=420;
uint32_t g_policySeed=1;
bool g_dynamicVerifyCount=false;
unsigned g_switchCostBytes=1500,g_hysteresisBytes=300,g_gainMultiplierBytes=24000;
std::ofstream g_roles,g_decisionsOut;
double g_rsuX=500.0,g_rsuY=2.0;
uint32_t g_preflightLeadMs=2000,g_initProbesTx=0,g_initProbesRx=0;
uint32_t g_preflightPairCount=0;
uint64_t g_initProbeBytes=0;
constexpr uint32_t INIT_PROBE_BYTES=8;

/* ---------------------------------------------------------------------------
 * Stage 9.8.1: PHY/MAC calibration observability and offline counterfactuals.
 *
 * Everything below is either a measurement or a *design* input. Nothing here
 * lets a runtime decision read future state: a forced leader plan is supplied
 * by the experimenter before the run and is recorded as such, and the PHY
 * traces are written after the fact from ns-3 trace sources.
 * ------------------------------------------------------------------------- */
std::array<uint8_t,4> g_forcedPlan{{0,0,0,0}};
bool g_forced=false,g_phyTrace=true;
int64_t g_assignStreams=-1;
std::ofstream g_outcomes,g_probeObs,g_phyFrames;
std::map<ns3::Mac48Address,uint8_t> g_macNode;
std::array<uint32_t,4> g_probeTxRound{{0,0,0,0}};
std::map<std::pair<unsigned,uint8_t>,bool> g_probeSent;


std::vector<std::string> split(const std::string& x,char ch){return M::split(x,ch);}
std::string fixed6(double d){std::ostringstream o;o<<std::fixed<<std::setprecision(6)<<d;return o.str();}
std::string clean(const std::string& line){if(!line.empty()&&line.back()=='\r')return line.substr(0,line.size()-1);return line;}
std::vector<std::string> columns(const std::string& line){return split(clean(line),',');}
M::Bytes blob(uint32_t value){M::Bytes x;M::u32(x,value);return x;}
std::string air_file(const M::Bytes& packet){
    const auto hash=g_crypto.hashhex(packet);const auto path=g_out/"air_frames"/(hash+".bin");
    if(!fs::exists(path)){std::ofstream f(path,std::ios::binary);f.write(reinterpret_cast<const char*>(packet.data()),packet.size());}
    return (fs::path("air_frames")/(hash+".bin")).generic_string();
}
std::string file_for(const M::Bytes& packet){const auto hash=g_crypto.hashhex(packet);const auto path=g_out/"signed_payloads"/(hash+".bin");if(!fs::exists(path)){std::ofstream o(path,std::ios::binary);o.write(reinterpret_cast<const char*>(packet.data()),packet.size());}return (fs::path("signed_payloads")/(hash+".bin")).generic_string();}
void ev(unsigned round,const std::string& what,uint8_t uid,const std::string& info=""){
    g_events<<fixed6(Simulator::Now().GetSeconds())<<','<<round<<','<<what<<','<<M::node(uid)<<','<<info<<'\n';
}
inline bool time_ok(unsigned round){return Simulator::Now().GetSeconds()<=g_rounds.at(round).deadline+1e-9;}
inline bool collect_ok(unsigned round){return Simulator::Now().GetSeconds()<=g_rounds.at(round).cutoff+1e-9;}
int idx(uint8_t node){return g_nodeIndex.at(node);}
uint8_t node_by_ip(Ipv4Address ip){for(size_t j=0;j<g_ips.size();++j)if(g_ips[j]==ip)return g_nodeIDs[j];return 0;}
void add16(M::Bytes& b,uint16_t x){M::u16(b,x);}void add32(M::Bytes& b,uint32_t x){M::u32(b,x);}

void load_keys(const fs::path& path){
    std::ifstream in(path);M::need(bool(in),"private test-only key file absent");std::string line;
    M::need(bool(std::getline(in,line))&&clean(line)=="node,private_key_hex,public_key_hex","invalid key CSV header");
    std::set<uint8_t> seen;
    while(std::getline(in,line))if(!line.empty()){
        auto p=columns(line);M::need(p.size()==3,"bad key row");const auto uid=M::node_id(p[0]);
        M::need(seen.insert(uid).second,"duplicate key");g_crypto.add(uid,M::unhex(p[1]),M::unhex(p[2]));
    }
    M::need(seen.size()==g_fleetSize+1 && seen.count(g_rsu),"fleet identities + RSU required");
    for(unsigned u=1;u<=g_fleetSize;u++)M::need(seen.count(uint8_t(u)),"missing active identity");
}
M::Bytes configuration(const Round& r){
    std::vector<uint8_t> committee=r.policy.committee;
    std::sort(committee.begin(),committee.end());
    std::string comm;for(auto c:committee){if(!comm.empty())comm+=';';comm+=M::node(c);}
    return M::packstr({"P98",std::to_string(r.policy.round),
        std::to_string(r.policy.epoch),std::to_string(r.policy.view),
        std::to_string(std::llround(r.start*1000)),M::node(r.policy.leader),
        comm,std::to_string(r.quorum),"1",std::to_string(r.policy.minEvidence),
         std::to_string(g_collectionMs),std::to_string(g_deadlineMs),
        std::to_string(std::llround(g_rsuX*100)),
        std::to_string(std::llround(g_rsuY*100))});
}
// Only ONE initial committee and leader are supplied by the input. Future
// decisions MUST be made by ns-3 runtime feedback (no future SUMO role table).
void load_rounds(const fs::path& path,double rsuX,double rsuY){
    std::ifstream in(path);M::need(bool(in),"Stage97 initial_roles.csv missing");
    std::string line;M::need(bool(std::getline(in,line)) && clean(line)==
        "start_s,leader,committee,quorum,fault_budget", "invalid Stage97 initial roles header");
    M::need(bool(std::getline(in,line)),"initial roles missing");
    auto p=columns(line);M::need(p.size()==5,"bad initial role row");
    M::need(!std::getline(in,line),"future roles supplied: prohibited");
    const double start=std::stod(p[0]);M::need(start>=3.0 && std::isfinite(start),"invalid initial time");
    const auto leader=M::node_id(p[1]);std::vector<uint8_t> committee;
    for(auto& name:split(p[2],';'))committee.push_back(M::node_id(name));
    std::sort(committee.begin(),committee.end());
    M::need(committee.size()==4 && std::set<uint8_t>(committee.begin(),committee.end()).size()==4,
        "Stage97 P1 uses one fixed four-member committee");
    M::need(std::find(committee.begin(),committee.end(),leader)!=committee.end() &&
            std::all_of(committee.begin(),committee.end(),[](uint8_t u){return u>=1&&u<=g_fleetSize;}),
            "leader/committee outside active fleet");
    M::need(p[3]=="3"&&p[4]=="1","f=1, q=3 are mandatory");
    g_rsuX=rsuX;g_rsuY=rsuY;
    for(unsigned rid=0;rid<4;rid++){
        auto& r=g_rounds[rid];r.start=start+rid*0.7;r.cutoff=r.start+g_collectionMs/1000.;
        r.deadline=r.start+g_deadlineMs/1000.;r.policy.round=uint8_t(rid);r.policy.epoch=1;
        r.policy.view=1;r.policy.leader=(rid==0?leader:0);
        r.policy.committee=committee;r.policy.minEvidence=g_stateQuorum;
        r.policy.roundStartMs=int64_t(std::llround(r.start*1000));r.quorum=3;
    }
    g_rounds[0].configHash=g_crypto.hashhex(configuration(g_rounds[0]));
    g_rounds[0].policy.configHash=g_rounds[0].configHash;
}
void load_states(const fs::path& path){
    std::ifstream in(path);M::need(bool(in),"states.csv missing");std::string line;
    M::need(bool(std::getline(in,line))&&clean(line)=="round,vehicle,observed_ms,x_cm,y_cm,speed_cms,send_offset_ms","state CSV header invalid");
    while(std::getline(in,line))if(!line.empty()){
        auto p=columns(line);M::need(p.size()==7,"bad state CSV row");auto rid=std::stoi(p[0]);M::need(rid>=0&&rid<4,"state wrong round");
        uint8_t uid=M::node_id(p[1]);M::need(uid>=1&&uid<=g_fleetSize,"non-active vehicle state");auto& r=g_rounds[rid];
        TraceState s; s.expected={std::stoi(p[3]),std::stoi(p[4]),std::stoi(p[5]),std::stoi(p[2])};s.sendOffsetMs=std::stoi(p[6]);
        M::need(s.sendOffsetMs>=0&&s.sendOffsetMs<80&&s.expected.observedMs<=std::llround(r.start*1000)&&s.expected.speed>=0,"state timestamp/window invalid");
        M::need(r.trace.emplace(uid,s).second,"duplicate state actor");
    }
    for(auto& r:g_rounds)M::need(r.trace.size()==g_fleetSize,"missing SUMO state row");
}

void load_schedule(const fs::path& path){
    std::ifstream in(path);M::need(bool(in),"Stage94 schedule CSV missing");std::string line;
    M::need(bool(std::getline(in,line))&&clean(line)=="round,vehicle,send_offset_ms", "Stage94 schedule CSV header mismatch");
    std::set<std::pair<int,uint8_t>> seen;
    while(std::getline(in,line))if(!line.empty()){
        auto p=columns(line);M::need(p.size()==3,"invalid Stage94 schedule row");
        int r=std::stoi(p[0]);M::need(r>=0&&r<4,"invalid schedule round");
        uint8_t u=M::node_id(p[1]);M::need(u!=g_rsu && g_rounds[r].trace.count(u),"unknown schedule vehicle");
        int ms=std::stoi(p[2]);M::need(ms>=0&&ms<=65,"schedule offset outside bounded collection window");
        M::need(seen.insert({r,u}).second,"duplicate Stage94 schedule actor");
        g_rounds[r].trace.at(u).sendOffsetMs=ms;
    }
    M::need(seen.size()==4*g_fleetSize,"one schedule entry per active vehicle per round required");
}

void preflight_probe(uint8_t source,uint8_t target,unsigned attempt){
    M::need(source!=target&&source>0&&target>0,"invalid neighbor probe endpoints");
    const uint8_t bytes[INIT_PROBE_BYTES]={'M','9','4','P',source,target,uint8_t(attempt),1};
    auto packet=Create<Packet>(bytes,INIT_PROBE_BYTES);
    int result=g_sockets.at(idx(source))->SendTo(packet,0,
               InetSocketAddress(g_ips.at(idx(target)),PORT));
    if(result>=0){g_initProbesTx++;g_initProbeBytes+=INIT_PROBE_BYTES;}
    g_initEvents<<fixed6(Simulator::Now().GetSeconds())<<",TX,"<<M::node(source)
       <<','<<M::node(target)<<','<<attempt<<','<<(result>=0?"SUBMITTED":"SENDTO_FAILED")
       <<','<<(result>=0?INIT_PROBE_BYTES:0)<<'\n';
}
void schedule_preflight(){
    if(g_initMode=="cold")return;
    std::set<std::pair<uint8_t,uint8_t>> pairs;
    for(const auto& r:std::vector<Round>{g_rounds[0]}){
        if(g_scheme=="direct"){
            for(const auto& member:r.trace)pairs.insert({member.first,g_rsu});
            continue;
        }
        if(g_scheme=="aggregation"){
            for(const auto& member:r.trace) if(member.first!=r.policy.leader)
                pairs.insert({member.first,r.policy.leader});
            pairs.insert({r.policy.leader,g_rsu});continue;
        }
        if(g_preflightArpFanout=="committee"){
            // Warm every vehicle's L2 path to EVERY committee member. The
            // committee is fixed for P1, so any leader the online policy can
            // pick is already resolvable when it takes over. Direction is
            // sender -> leader only: that is the unicast state submission path
            // a leader change invalidates. Charged like any other probe.
            for(const auto& member:r.trace)
                for(auto candidate:r.policy.committee)
                    if(candidate!=member.first)pairs.insert({member.first,candidate});
        }else{
            for(const auto& member:r.trace) if(member.first!=r.policy.leader)
                pairs.insert({member.first,r.policy.leader});
        }
        for(auto member:r.policy.committee){
            pairs.insert({g_rsu,member});
            // The first authenticated configuration requires committee ACKs
            // and per-candidate link feedback to RSU. Charge these ARP paths.
            pairs.insert({member,g_rsu});
            if(member!=r.policy.leader){
                // Superset invariant: committee fanout must contain every path
                // the leader-only fanout already paid for, so the two are
                // comparable without an uncharged path appearing on one side.
                if(g_preflightArpFanout!="committee")pairs.insert({member,r.policy.leader});
                // All arms pay for identical directed sender->voter ARP
                // reachability, including modes that initially broadcast.
                pairs.insert({r.policy.leader,member});
            }
        }
        pairs.insert({r.policy.leader,g_rsu});pairs.insert({g_rsu,r.policy.leader});
    }
    const double first=g_rounds[0].start-double(g_preflightLeadMs)/1000.0;
    M::need(first>=0.1,"preflight start too early for mobility trace");
    g_preflightPairCount=uint32_t(pairs.size());
    // Failing here is cheaper than a silently truncated warm-up: two waves of
    // every pair must still finish 100 ms before round 0 opens.
    M::need(first+0.70+double(g_preflightPairCount)*0.002<g_rounds[0].start-0.10,
            "preflight ARP fanout does not fit before round 0");
    // Two explicit, metered waves. The first precedes a potential 1-second
    // ARP retry timer; the second is not hidden/free initialization traffic.
    unsigned index=0;
    for(const auto& pair:pairs){
        for(unsigned attempt=0;attempt<2;attempt++){
            double t=first+double(attempt)*0.70+double(index)*0.002;
            M::need(t<g_rounds[0].start-0.10,"preflight probes overlap first consensus round");
            Simulator::Schedule(Seconds(t),&preflight_probe,pair.first,pair.second,attempt);
        }
        index++;
    }
}

void load_mobility(const fs::path& path,double& lastTime){
    std::ifstream in(path);M::need(bool(in),"SUMO mobility file missing");std::string line;
    M::need(bool(std::getline(in,line))&&clean(line)=="time_s,node,x_m,y_m,speed_mps,active","bad FCD CSV format");
    for(size_t i=0;i<g_nodeIDs.size();i++){
        auto model=CreateObject<ConstantPositionMobilityModel>();g_nodes.Get(i)->AggregateObject(model);
        model->SetPosition(Vector(1e7+i*100.,0,0));g_positions.push_back(model);
    }
    lastTime=0;std::set<std::pair<double,uint8_t>> seen;
    while(std::getline(in,line))if(!line.empty()){
        auto p=columns(line);M::need(p.size()==6,"invalid mobility row");
        auto uid=M::node_id(p[1]);M::need(uid>=1&&uid<=g_fleetSize,"non-active vehicle in FCD");double t=std::stod(p[0]),x=std::stod(p[2]),y=std::stod(p[3]);
        M::need(t>=0&&std::isfinite(t)&&std::isfinite(x)&&std::isfinite(y)&&seen.insert({t,uid}).second,"invalid/duplicate FCD sample");
        if(p[5]=="0")x=1e7+idx(uid)*100.;else M::need(p[5]=="1","invalid active column");
        Simulator::Schedule(Seconds(t),&ConstantPositionMobilityModel::SetPosition,g_positions.at(idx(uid)),Vector(x,y,0));
        lastTime=std::max(lastTime,t);
    }
}

M::Bytes evidence_blob(const M::Bytes& signedData,bool compressed){
    M::need(!signedData.empty()&&signedData.size()<=100000,"oversized evidence");
    M::Bytes b;M::u32(b,uint32_t(signedData.size()));
    auto hash=g_crypto.hash(signedData);b.insert(b.end(),hash.begin(),hash.end());
    if(compressed){macc96::Zlib codec;auto z=codec.deflate(signedData);b.insert(b.end(),z.begin(),z.end());}
    else b.insert(b.end(),signedData.begin(),signedData.end());
    return b;
}
void evidence_fragment_tx(uint32_t id,uint16_t part,uint8_t target,std::string phase){
    const auto it=g_packets.find(id);
    if(it==g_packets.end()||!time_ok(it->second.round))return;
    const auto& x=it->second;auto wireIt=g_evidenceWire.find(id);
    if(wireIt==g_evidenceWire.end())return;
    const auto& w=wireIt->second;const unsigned total=(w.size()+g_chunkBytes-1)/g_chunkBytes;
    if(part>=total)return;
    const size_t lo=size_t(part)*g_chunkBytes,hi=std::min(w.size(),lo+g_chunkBytes);
    M::Bytes frame;add32(frame,WIRE_MAGIC);add32(frame,id);add16(frame,part);add16(frame,total);
    frame.push_back(2);frame.push_back(uint8_t((x.round<<1)|g_evidenceCodec.at(id)));
    add16(frame,uint16_t(hi-lo));frame.insert(frame.end(),w.begin()+lo,w.begin()+hi);
    auto dst=target?g_ips.at(idx(target)):Ipv4Address("255.255.255.255");
    int accepted=g_sockets.at(idx(x.source))->SendTo(Create<Packet>(frame.data(),frame.size()),0,InetSocketAddress(dst,PORT));
    if(accepted<0)return;
    auto now=fixed6(Simulator::Now().GetSeconds());auto hash=g_crypto.hashhex(frame);auto file=air_file(frame);
    g_txBytes+=frame.size();g_txFrags++;g_evidenceAirTxBytes+=frame.size();
    if(phase=="nack_retx")g_retxTx++;if(phase=="fallback_retx")g_fallbackTx++;
    g_txfrag<<now<<','<<id<<','<<M::node(x.source)<<','<<(target?M::node(target):"BCAST")
            <<','<<part<<','<<total<<','<<frame.size()<<'\n';
    g_airTx<<now<<','<<id<<','<<unsigned(x.round)<<','<<M::node(x.source)<<','<<(target?M::node(target):"BCAST")
           <<','<<part<<','<<total<<','<<unsigned(g_evidenceCodec.at(id))<<','<<phase<<','<<hash<<','<<frame.size()<<','<<file<<'\n';
    ev(x.round,"evidence_air_tx",x.source,phase+":"+std::to_string(part)+":"+(target?M::node(target):"BCAST"));
}
void send_evidence_frames(uint32_t id,uint8_t target,const std::string& phase,unsigned first=0,unsigned last=0){
    auto& w=g_evidenceWire.at(id);unsigned total=(w.size()+g_chunkBytes-1)/g_chunkBytes;
    if(last==0)last=total;
    for(unsigned k=first;k<last;k++)Simulator::Schedule(MilliSeconds(g_gapMs*(k-first)),
            &evidence_fragment_tx,id,uint16_t(k),target,phase);
}
void frag_tx(uint32_t id,uint16_t part){
    auto it=g_packets.find(id);if(it==g_packets.end())return;
    const auto& x=it->second; if(!time_ok(x.round))return;
    const unsigned total=(x.payload.size()+g_chunkBytes-1)/g_chunkBytes;
    const size_t lo=size_t(part)*g_chunkBytes,hi=std::min(x.payload.size(),lo+g_chunkBytes);
    if(part>=total)return;
    M::Bytes wire;add32(wire,WIRE_MAGIC);add32(wire,id);add16(wire,part);add16(wire,total);
    wire.push_back(1);wire.push_back(0);add16(wire,uint16_t(hi-lo));
    wire.insert(wire.end(),x.payload.begin()+lo,x.payload.begin()+hi);
    auto ip=x.target==0 ? Ipv4Address("255.255.255.255") : g_ips.at(idx(x.target));
    Ptr<Packet> pkt=Create<Packet>(wire.data(),wire.size());
    int result=g_sockets.at(idx(x.source))->SendTo(pkt,0,InetSocketAddress(ip,PORT));
    if(result>=0){g_txBytes+=wire.size();g_txFrags++;g_txfrag<<fixed6(Simulator::Now().GetSeconds())<<','<<id<<','<<M::node(x.source)<<','<<(x.target==0?"BCAST":M::node(x.target))<<','<<part<<','<<total<<','<<wire.size()<<'\n';}
}
void transmit(uint32_t id){
    auto it=g_packets.find(id);if(it==g_packets.end())return;const auto& x=it->second;
    if(!time_ok(x.round)){ev(x.round,"tx_after_deadline_blocked",x.source);return;}
    const std::string path=file_for(x.payload);
    g_tx<<fixed6(Simulator::Now().GetSeconds())<<','<<id<<','<<int(x.round)<<','<<int(x.kind)<<','<<M::node(x.source)<<','<<(x.target==0?"BCAST":M::node(x.target))<<','<<g_crypto.hashhex(x.payload)<<','<<x.payload.size()<<','<<path<<'\n';
    ev(x.round,"online_signed_tx",x.source,std::to_string(id));
    if(x.kind==M::PROPOSAL){
        bool compressed=(g_transport!="raw_unicast");
        auto wire=evidence_blob(x.payload,compressed);
        g_evidenceOriginalBytes+=x.payload.size();g_evidenceTransportBytes+=wire.size();
        g_evidenceCodec[id]=compressed?1:0;g_evidenceWire[id]=std::move(wire);
        g_activeProposal[x.round]=id;
        auto total=(g_evidenceWire.at(id).size()+g_chunkBytes-1)/g_chunkBytes;
        M::need(total>0&&total<=200,"too many evidence chunks");
        const auto& cm=g_rounds[x.round].policy.committee;
        if(g_transport=="raw_unicast"){
            unsigned offset=0;
            for(auto member:cm)if(member!=x.source){
                for(unsigned k=0;k<total;k++)Simulator::Schedule(MilliSeconds(g_gapMs*offset++),
                    &evidence_fragment_tx,id,uint16_t(k),member,std::string("raw_unicast"));
            }
        }else send_evidence_frames(id,0,"initial_broadcast");
        ev(x.round,"evidence_transport_started",x.source,g_transport+":"+std::to_string(total));
    }else{
        const unsigned total=(x.payload.size()+g_chunkBytes-1)/g_chunkBytes;
        M::need(total>0&&total<=200,"online message size exceeds 200-fragment cap");
        for(unsigned part=0;part<total;part++)Simulator::Schedule(MilliSeconds(g_gapMs*part),&frag_tx,id,uint16_t(part));
    }
}
uint32_t send(M::Message msg){
    M::need(time_ok(msg.round),"signing after consensus deadline");
    auto bytes=M::encode(msg,g_crypto);M::need(bytes.size()<=100000,"oversized signed application message");
    uint32_t id=g_nextId++;g_packets[id]={id,msg.round,msg.kind,msg.from,msg.to,std::move(bytes)};
    Simulator::Schedule(MicroSeconds(g_signUs+(msg.kind==M::PROPOSAL&&g_transport!="raw_unicast"?g_compressUs:0)),&transmit,id);
    return id;
}
M::Bytes local_sign(M::Message msg){
    M::need(time_ok(msg.round),"late local signature");auto bytes=M::encode(msg,g_crypto);
    auto id=g_nextId++;auto path=file_for(bytes);
    g_local<<fixed6(Simulator::Now().GetSeconds()+g_signUs/1e6)<<','<<id<<','<<int(msg.round)<<','<<int(msg.kind)<<','<<M::node(msg.from)<<','<<M::node(msg.to)<<','<<g_crypto.hashhex(bytes)<<','<<bytes.size()<<','<<path<<'\n';
    ev(msg.round,"online_local_signature",msg.from,std::to_string(id));return bytes;
}
void maybe_report(unsigned r);
void issue_nack(unsigned r,uint8_t member,std::string phase){
    if(g_transport!="nack_selective"&&g_transport!="nack_fallback")return;
    auto& x=g_rounds.at(r);
    if(!time_ok(r)||member==x.policy.leader||!x.configured.count(member)||x.voted.count(member))return;
    uint32_t known=0;auto found=g_seenProposal.find({r,member});
    if(found!=g_seenProposal.end())known=found->second;
    std::string partList="ALL";
    if(known){const auto it=g_parts.find({known,member});
        if(it!=g_parts.end()&&!it->second.got.empty()&&!it->second.completed){
            partList=macc96::list(macc96::missing(it->second.got,unsigned(it->second.got.size())));
        }
    }
    if(partList.empty())return;
    M::Message n;n.kind=M::NACK;n.round=r;n.epoch=x.policy.epoch;n.from=member;n.to=x.policy.leader;
    n.body=M::packstr({"NACK96",x.configHash,phase,std::to_string(known),partList});
    send(n);g_nackTx++;ev(r,"nack_signed_submitted",member,phase+":"+partList);
}
void flush_retry(unsigned r){
    g_retryFlushScheduled.erase(r);
    const auto id=g_activeProposal.find(r);if(id==g_activeProposal.end())return;
    auto jobs=std::move(g_pendingRetry[r]);g_pendingRetry[r].clear();
    for(auto& [part,members]:jobs){
        auto& count=g_retryCounts[{r,part}];if(count>=g_maxReTxPerFragment)continue;
        ++count;
        uint8_t dst=members.size()>1?0:*members.begin();
        evidence_fragment_tx(id->second,uint16_t(part),dst,"nack_retx");
    }
}
void accept_nack(unsigned r,uint8_t from,const M::Message& msg){
    auto& x=g_rounds[r];
    M::need(g_transport=="nack_selective"||g_transport=="nack_fallback","recovery disabled");
    M::need(msg.kind==M::NACK&&msg.to==x.policy.leader&&
           from!=x.policy.leader&&std::find(x.policy.committee.begin(),x.policy.committee.end(),from)!=x.policy.committee.end(),
           "unauthorized NACK endpoint");
    auto fields=M::unstr(msg.body);
    M::need(fields.size()==5&&fields[0]=="NACK96"&&fields[1]==x.configHash,"NACK not bound to round config");
    const auto phase=fields[2];M::need(phase=="1"||phase=="2"||phase=="F","unknown recovery phase");
    M::need(phase!="F"||g_transport=="nack_fallback","fallback not enabled");
    M::need(g_handledNack.insert({r,from,phase}).second,"duplicate NACK phase");
    const auto active=g_activeProposal.find(r);
    if(active==g_activeProposal.end()){ev(r,"nack_no_proposal",x.policy.leader,phase);return;}
    auto known=std::stoul(fields[3]);M::need(known==0||known==active->second,"NACK points to wrong proposal");
    auto& wire=g_evidenceWire.at(active->second);unsigned total=(wire.size()+g_chunkBytes-1)/g_chunkBytes;
    auto required=macc96::parse(fields[4],total);
    g_nackRx++;g_recovery<<fixed6(Simulator::Now().GetSeconds())<<','<<r<<','<<M::node(from)
        <<','<<phase<<','<<fields[3]<<','<<fields[4]<<",SIGNED_NACK_ACCEPTED\n";
    if(phase=="F"){
        if(g_fallbackDone.insert({r,from}).second){
            for(unsigned k=0;k<total;k++)Simulator::Schedule(MilliSeconds(g_gapMs*k),
                &evidence_fragment_tx,active->second,uint16_t(k),from,std::string("fallback_retx"));
        }
    }else{
        for(auto k:required)g_pendingRetry[r][k].insert(from);
        if(!g_retryFlushScheduled.count(r)){
            g_retryFlushScheduled.insert(r);
            Simulator::Schedule(MilliSeconds(g_nackMergeMs),&flush_retry,r);
        }
    }
}

void collect_close(unsigned r){
    auto& x=g_rounds.at(r);
    if(g_scheme=="direct")return; // direct has no collector and no QC
    if(x.proposed)return;
    if(g_scheme=="aggregation"){
        if(x.receivedStates.size()<x.policy.minEvidence){
            x.failedCoverage=true;ev(r,"service_coverage_failure",x.policy.leader,
                            std::to_string(x.receivedStates.size()));return;
        }
        // The aggregation service has only an authorized-aggregator signature,
        // not individually verifiable evidence at RSU or a quorum certificate.
        x.frozen=M::evidence_of(g_crypto,x.policy,{},[&](){
           std::vector<M::Bytes> s;for(auto& a:x.receivedStates)s.push_back(a.second);return s;
        }());
        int submittedMean=x.frozen.mean;
        if(g_attack=="signed_false_aggregate")submittedMean+=1000;
        M::Message report;report.kind=M::REPORT;report.round=r;report.epoch=x.policy.epoch;
        report.from=x.policy.leader;report.to=g_rsu;
        report.body=M::packstr({"SERVICE_AGG95",x.configHash,
             std::to_string(x.frozen.bitmap),std::to_string(submittedMean),
             std::to_string(x.frozen.members.size())});
        x.reportSent=true;ev(r,"service_aggregate_signed",x.policy.leader,
                       std::to_string(submittedMean));send(report);return;
    }
    if(x.receivedStates.size()<x.policy.minEvidence){x.failedCoverage=true;ev(r,"coverage_failure",x.policy.leader,std::to_string(x.receivedStates.size()));return;}
    if(!x.configured.count(x.policy.leader)){ev(r,"leader_config_missing",x.policy.leader);return;}
    std::vector<M::Bytes> states;for(auto& [_,msg]:x.receivedStates)states.push_back(msg);
    x.frozen=M::evidence_of(g_crypto,x.policy,{},states);
    x.proposed=true;
    M::Message p;p.kind=M::PROPOSAL;p.round=r;p.epoch=x.policy.epoch;p.from=x.policy.leader;p.to=0;
    p.body=M::pack(M::proposal_parts(x.policy,x.frozen));
    // The collector must sign its own vote against the exact frozen set.
    M::Message local;local.kind=M::VOTE;local.round=r;local.epoch=x.policy.epoch;
    local.from=x.policy.leader;local.to=x.policy.leader;local.body=M::pack(M::vote_parts(x.policy,x.frozen));
    x.receivedVotes[x.policy.leader]=local_sign(local);x.localVoted=true;
    // Locally authenticated proposal exists even though the leader does not
    // receive its own UDP broadcast. Never misreport this as radio loss.
    g_proposalAccepted[{r,x.policy.leader}]=true;
    ev(r,"leader_local_proposal_authenticated",x.policy.leader);
    ev(r,"evidence_frozen",x.policy.leader,std::to_string(states.size()));
    send(p); // send after actual receipt and evidence freeze, NEVER pre-signed
}
void create_state(unsigned r,uint8_t uid){
    auto& x=g_rounds.at(r);if(!collect_ok(r))return;
    auto t=x.trace.at(uid).expected;
    // The sender reads ONLY its own sampled state row. No global SUMO-truth
    // comparison is made by protocol validators (offline audit may use truth).
    if(!x.installed.count(uid)){
        ev(r,"state_without_installed_activation_blocked",uid);return;
    }
    M::Message m;m.kind=M::STATE;m.round=r;m.epoch=x.policy.epoch;m.from=uid;
    m.to=(g_scheme=="direct"?g_rsu:x.policy.leader);
    m.body=M::packstr({x.configHash,std::to_string(t.x),std::to_string(t.y),
                   std::to_string(t.speed),std::to_string(t.observedMs)});
    if(uid==x.policy.leader && g_scheme!="direct"){
        auto bytes=local_sign(m);
        Simulator::Schedule(MicroSeconds(g_signUs+g_verifyUs),[r,uid,bytes]() {
            auto& rd=g_rounds[r];if(!collect_ok(r))return;
            auto msg=M::decode(bytes,g_crypto);M::check_state(msg,rd.policy,{});
            rd.receivedStates[uid]=bytes;ev(r,"local_state_verified",uid);
        });
    }else{send(m);}
}
void create_prepare(unsigned r){
    auto& rd=g_rounds[r];M::need(rd.policy.leader>0,"future leader undecided");
    M::Message m;m.kind=M::CONFIG;m.from=g_rsu;m.to=0;
    m.round=r;m.epoch=rd.policy.epoch;m.body=configuration(rd);
    M::need(g_crypto.hashhex(m.body)==rd.configHash,"prepare config hash mismatch");
    send(m);ev(r,"config_prepare_broadcast",g_rsu,rd.configHash);
}
void send_activation(unsigned r){
    auto& rd=g_rounds[r];if(rd.activationSent)return;
    M::need(rd.configAcks.size()>=rd.quorum,"activation before quorum of actual received acknowledgments");
    rd.activationSent=true;M::Message msg;
    msg.kind=M::ACTIVATE;msg.round=r;msg.epoch=rd.policy.epoch;
    msg.from=g_rsu;msg.to=0;
    msg.body=M::packstr({"ACT98",rd.configHash,std::to_string(rd.policy.view)});
    send(msg);ev(r,"config_activate_broadcast",g_rsu,std::to_string(rd.configAcks.size()));
    g_roles<<r<<','<<fixed6(rd.start)<<','<<rd.policy.epoch<<','<<rd.policy.view<<','
           <<M::node(rd.policy.leader)<<','<<rd.configHash<<','<<fixed6(Simulator::Now().GetSeconds())<<'\n';
}
void on_config_prepare(unsigned r,uint8_t receiver,const M::Message& msg){
    auto& rd=g_rounds[r];M::need(msg.from==g_rsu&&msg.to==0&&msg.kind==M::CONFIG,
        "unauthorized configuration proposal");
    M::need(g_crypto.hashhex(msg.body)==rd.configHash && msg.body==configuration(rd),
        "prepare mismatch from active RSU proposal");
    rd.prepareSeen.insert(receiver);
    if(std::find(rd.policy.committee.begin(),rd.policy.committee.end(),receiver)==rd.policy.committee.end())return;
    M::Message a;a.kind=M::CONFIG_ACK;a.round=r;a.epoch=rd.policy.epoch;
    a.from=receiver;a.to=g_rsu;
    a.body=M::packstr({"PREPARE_ACK98",rd.configHash,std::to_string(rd.policy.view)});
    send(a);ev(r,"config_prepare_ack_sent",receiver);
}
void on_config_activation(unsigned r,uint8_t receiver,const M::Message& msg){
    auto& rd=g_rounds[r];M::need(msg.kind==M::ACTIVATE&&msg.from==g_rsu&&msg.to==0,
       "activation not signed by RSU");
    M::need(rd.prepareSeen.count(receiver) &&
        M::unpack(msg.body)==std::vector<M::Bytes>({M::raw("ACT98"),M::raw(rd.configHash),
            M::raw(std::to_string(rd.policy.view))}),"activation before a matching prepared config");
    rd.installed.insert(receiver);
    if(std::find(rd.policy.committee.begin(),rd.policy.committee.end(),receiver)!=rd.policy.committee.end())
        rd.configured.insert(receiver);
    ev(r,"config_activated_at_vehicle",receiver);
}
void issue_link_probe(unsigned r,uint8_t uid){
    auto& rd=g_rounds.at(r);
    if(!time_ok(r)||!rd.installed.count(uid))return;
    M::Message probe;probe.kind=M::LINK_PROBE;probe.round=r;probe.epoch=rd.policy.epoch;
    probe.from=uid;probe.to=0;
    probe.body=M::packstr({"BEACON98",rd.configHash,std::to_string(r)});
    ++g_probeTx;g_probeTxRound.at(r)++;g_probeSent[{r,uid}]=true;send(probe);
    ev(r,"signed_candidate_probe_sent",uid);
}
void issue_link_feedback(unsigned r,uint8_t uid){
    auto& rd=g_rounds[r];
    if(!time_ok(r)||!rd.installed.count(uid))return;
    if(std::find(rd.policy.committee.begin(),rd.policy.committee.end(),uid)==rd.policy.committee.end())return;
    // This callback is invoked ON THE SENDING VEHICLE. Only its own signed
    // mobility reading and receiver-local proposal delivery state are used.
    const auto state=rd.trace.at(uid).expected;
    const bool local=(uid==rd.policy.leader);
    const bool received=local ? (rd.proposed && rd.localVoted)
                              : bool(g_proposalAccepted[{r,uid}]);
    M::Message m;m.kind=M::LINK_FEEDBACK;m.round=r;m.epoch=rd.policy.epoch;
    m.from=uid;m.to=g_rsu;
    uint32_t mask=uint32_t(1)<<(uid-1); // self is the local observation, not received over-air
    for(uint8_t from:g_probeHeard[{r,uid}])mask |= (uint32_t(1)<<(from-1));
    m.body=M::packstr({"OBS98",rd.configHash,std::to_string(state.observedMs),
        std::to_string(state.x),std::to_string(state.y),std::to_string(state.speed),
        received?"1":"0",std::to_string(mask)});
    send(m);ev(r,"signed_feedback_sent",uid,
    received?(local?"proposal_local_authenticated":"proposal_radio_received"):
             (local?"proposal_not_created":"proposal_radio_missing"));
}
void choose_next(unsigned previous){
    if(previous>=3)return;
    auto& prev=g_rounds[previous];auto& upcoming=g_rounds[previous+1];
    for(auto uid:prev.policy.committee){
        auto& h=g_history[uid];h.opportunities++;
        const auto it=g_feedback[previous].find(uid);
        if(it!=g_feedback[previous].end()){
            h.received++;
            // Controlled accounting ablation: wire stays correct; only the
            // incumbent's selector input is masked, then the protocol acts online.
            h.proposals+=(it->second.proposalReceived &&
                !(g_scheme=="cost_bit_legacy" && uid==prev.policy.leader))?1:0;
            // Only the signed mask ACTUALLY RECEIVED at RSU is used. Each member
            // could receive from 19 other vehicles, not itself.
            h.probeOpportunities+=g_fleetSize-1;
            h.observedProbeSenders+=unsigned(__builtin_popcount(it->second.probeMask))-1;
            h.latest=it->second;h.hasLatest=true;
        }
    }
    auto choice=macc98select::select(prev.policy.committee,prev.policy.leader,
          g_history,int64_t(std::llround(Simulator::Now().GetSeconds()*1000)),
          g_rsuX,g_rsuY,g_scheme,previous+1-g_lastSwitchRound,
          g_switchCostBytes,12000,g_hysteresisBytes,g_gainMultiplierBytes,
           g_fleetSize,g_stateQuorum,g_policySeed,previous);
    if(g_forced){
        const auto forced=g_forcedPlan[previous+1];
        macc98select::History blank;
        auto found=g_history.find(forced);
        auto estimate=macc98select::policy_estimate(forced,found==g_history.end()?blank:found->second,
            int64_t(std::llround(Simulator::Now().GetSeconds()*1000)),g_rsuX,g_rsuY,"fixed",
            g_fleetSize,g_stateQuorum,g_policySeed,previous);
        choice.chosen=forced;choice.chosenScore=estimate.score;
        choice.switched=forced!=prev.policy.leader;
        choice.estimatedGainBytes=(choice.chosenScore-choice.previousScore)*12000.;
        choice.blockedBy="forced_plan";
    }else if(g_maxSwitchRequests && g_switchCount>=g_maxSwitchRequests && choice.switched){
        choice.chosen=choice.previous;choice.chosenScore=choice.previousScore;
        choice.estimatedGainBytes=0.;choice.switched=false;
        choice.blockedBy="request_budget_exhausted";
    }
    upcoming.policy.leader=choice.chosen;
    upcoming.policy.view=uint16_t(prev.policy.view+(choice.switched?1:0));
    upcoming.policy.epoch=prev.policy.epoch; // Membership unchanged in P1
    upcoming.configHash=g_crypto.hashhex(configuration(upcoming));
    upcoming.policy.configHash=upcoming.configHash;
    // 切换决策在发送 PREPARE 前就消耗额度，与下一轮是否成功无关。
    if(choice.switched){g_switchCount++;g_lastSwitchRound=previous+1;}
    g_decisions++;
    g_decisionsOut<<previous<<','<<previous+1<<','<<fixed6(Simulator::Now().GetSeconds())<<','
        <<M::node(prev.policy.leader)<<','<<M::node(choice.chosen)<<','
        <<fixed6(choice.previousScore)<<','<<fixed6(choice.chosenScore)<<','<<fixed6(choice.estimatedGainBytes)<<','
        <<choice.estimatedSwitchBytes<<','<<(choice.switched?1:0)<<','
        <<M::node(choice.bestUid)<<','<<fixed6(choice.bestScore)<<','<<fixed6(choice.bestGainBytes)<<','
        <<fixed6(choice.gateBytes)<<','<<choice.blockedBy<<'\n';
    ev(previous+1,"rsu_online_decision",g_rsu,
       M::node(prev.policy.leader)+"_to_"+M::node(choice.chosen));
    create_prepare(previous+1);
}
void process_proposal(unsigned r,uint8_t receiver,const M::Bytes& signedBytes){
    auto& x=g_rounds[r];if(!time_ok(r)||!x.configured.count(receiver)||x.voted.count(receiver))return;
    auto parsed=M::decode(signedBytes,g_crypto);
    auto e=M::validate_proposal(g_crypto,parsed,x.policy,{});
    // All evidence checked with Ed25519 before the member signs this vote.
    x.proposedTo.insert(receiver);
    g_proposalAccepted[{r,receiver}]=true;
    M::Message vote;vote.kind=M::VOTE;vote.round=r;vote.epoch=x.policy.epoch;
    vote.from=receiver;vote.to=x.policy.leader;vote.body=M::pack(M::vote_parts(x.policy,e));
    x.voted.insert(receiver);ev(r,"committee_evidence_verified",receiver,std::to_string(e.members.size()));send(vote);
}
void maybe_report(unsigned r){
    auto& x=g_rounds[r];if(!time_ok(r)||!x.proposed||x.reportSent||x.receivedVotes.size()<x.quorum)return;
    std::vector<M::Bytes> ballots;for(auto& [uid,bytes]:x.receivedVotes){
        auto vote=M::decode(bytes,g_crypto);M::check_vote(vote,x.policy,x.frozen);ballots.push_back(bytes);
    }
    x.reportSent=true;x.activeReportDigest=x.frozen.reportDigest;
    M::Message report;report.kind=M::REPORT;report.round=r;report.epoch=x.policy.epoch;
    report.from=x.policy.leader;report.to=g_rsu;
    report.body=M::pack(M::report_parts(x.policy,x.frozen,ballots));
    ev(r,"quorum_formed_online",x.policy.leader,std::to_string(ballots.size()));send(report);
}
void accept_authenticated(uint8_t receiver,uint8_t sender,uint32_t id,M::Bytes signedBytes){
    M::Message m;
    try{m=M::decode(signedBytes,g_crypto);}catch(const std::exception& e){g_invalid++;return;}
    if(m.from!=sender||m.round>=4||(m.to!=receiver&&m.to!=0)){g_invalid++;return;}
    unsigned r=m.round;auto& x=g_rounds[r];
    if(!time_ok(r)){ev(r,"late_verified_rx",receiver,std::to_string(id));return;}
    if(m.epoch!=x.policy.epoch){g_invalid++;return;}
    try{
        if(g_scheme=="direct"){
            if(m.kind==M::STATE && receiver==g_rsu){
                auto parsed=M::unstr(m.body);
                // Direct RSU knows the sender identity and signed fields,
                // not the sender's objective SUMO ground truth. Physical-state
                // consistency is checked by the OFFLINE experiment auditor.
                M::need(parsed.size()==5 && parsed[0]==x.configHash,
                   "invalid Direct service state format/config");
                x.directOnTime.insert(sender);
                ev(r,"direct_signed_state_verified",receiver,M::node(sender));
            }
            return;
        }
        if(g_scheme=="aggregation"){
            if(m.kind==M::STATE && receiver==x.policy.leader && collect_ok(r)){
                M::check_state(m,x.policy,{});
                x.receivedStates.emplace(sender,signedBytes);
                ev(r,"service_state_received",receiver,M::node(sender));
            }else if(m.kind==M::REPORT && receiver==g_rsu && sender==x.policy.leader){
                auto p=M::unstr(m.body);M::need(p.size()==5 && p[0]=="SERVICE_AGG95"
                  &&p[1]==x.configHash,"invalid service aggregate signature/binding");
                const auto mask=std::stoul(p[2]);const auto n=std::stoul(p[4]);
                M::need(n>=g_stateQuorum && n<=g_fleetSize && __builtin_popcount(mask)==int(n),
                  "invalid service reported coverage");
                x.serviceDelivered=true;
                // Signed aggregator claims are NOT independently substantiated
                // by individual vehicle signatures: explicitly no QC here.
                ev(r,"aggregation_signed_report_accepted_no_qc",receiver,p[3]);
            }
            return;
        }
        if(m.kind==M::CONFIG){
            on_config_prepare(r,receiver,m);
        }else if(m.kind==M::CONFIG_ACK && receiver==g_rsu){
            M::need(sender!=g_rsu&&std::find(x.policy.committee.begin(),x.policy.committee.end(),sender)!=x.policy.committee.end(),
                "config ack from nonmember");
            M::need(M::unpack(m.body)==std::vector<M::Bytes>({M::raw("PREPARE_ACK98"),
                M::raw(x.configHash),M::raw(std::to_string(x.policy.view))}),
                "config ack not bound to prepared configuration");
            if(x.configAcks.insert(sender).second){
                ev(r,"config_ack_received",g_rsu,M::node(sender));
                if(x.configAcks.size()>=x.quorum)send_activation(r);
            }
        }else if(m.kind==M::ACTIVATE){
            on_config_activation(r,receiver,m);
        }else if(m.kind==M::LINK_PROBE && receiver!=g_rsu){
            const auto parts=M::unstr(m.body);
            M::need(parts.size()==3 && parts[0]=="BEACON98" &&
                parts[1]==x.configHash && parts[2]==std::to_string(r) &&
                sender>=1 && sender<=g_fleetSize && receiver!=sender,
                "bad candidate probe/config/identity");
            if(std::find(x.policy.committee.begin(),x.policy.committee.end(),receiver)
               !=x.policy.committee.end() && x.installed.count(receiver)){
                // This is the receiver's OWN UDP callback and not a PHY global oracle.
                if(g_probeHeard[{r,receiver}].insert(sender).second)++g_probeRx;
                ev(r,"signed_candidate_probe_received",receiver,M::node(sender));
            }
        }else if(m.kind==M::LINK_FEEDBACK && receiver==g_rsu){
            M::need(std::find(x.policy.committee.begin(),x.policy.committee.end(),sender)!=x.policy.committee.end(),
                "feedback from unauthorized member");
            auto body=M::unstr(m.body);
            M::need(body.size()==8&&body[0]=="OBS98"&&body[1]==x.configHash,
                "feedback identity/config invalid");
            macc98select::Observation obs;
            obs.uid=sender;obs.sampleMs=std::stoll(body[2]);obs.xCm=std::stoi(body[3]);
            obs.yCm=std::stoi(body[4]);obs.speedCms=std::stoi(body[5]);
            obs.proposalReceived=(body[6]=="1");
            const auto rawMask=std::stoul(body[7]);
            M::need(std::to_string(rawMask)==body[7] && rawMask<(uint32_t(1)<<g_fleetSize) &&
                    (rawMask & (uint32_t(1)<<(sender-1))),"bad feedback beacon mask");
            obs.probeMask=uint32_t(rawMask);
            M::need(body[6]=="0"||body[6]=="1","bad feedback boolean");
            M::need(obs.sampleMs>=0 && obs.sampleMs<=int64_t(std::llround(Simulator::Now().GetSeconds()*1000)) &&
                obs.speedCms>=0 && obs.speedCms<=100000 && std::abs(obs.xCm)<=100000000 &&
                std::abs(obs.yCm)<=100000000,"invalid feedback observation");
            if(g_feedback[r].emplace(sender,obs).second){g_feedbackRx++;
                ev(r,"signed_feedback_received",g_rsu,M::node(sender));}
        }else if(m.kind==M::STATE && receiver==x.policy.leader && collect_ok(r)
                 && x.installed.count(receiver)){
            M::check_state(m,x.policy,{});
            if(!x.receivedStates.count(sender)){x.receivedStates[sender]=signedBytes;ev(r,"state_verified",receiver,M::node(sender));}
        }else if(m.kind==M::PROPOSAL && receiver!=x.policy.leader && x.policy.leader==sender){
            if(x.configured.count(receiver))process_proposal(r,receiver,signedBytes);
            else ev(r,"proposal_without_config_ignored",receiver);
        }else if(m.kind==M::NACK && receiver==x.policy.leader){
            accept_nack(r,sender,m);
        }else if(m.kind==M::VOTE && receiver==x.policy.leader && x.proposed){
            M::check_vote(m,x.policy,x.frozen);
            if(!x.receivedVotes.count(sender)){x.receivedVotes[sender]=signedBytes;ev(r,"vote_verified",receiver,M::node(sender));maybe_report(r);}
        }else if(m.kind==M::REPORT && receiver==g_rsu && sender==x.policy.leader){
            M::need(x.activationSent && x.configAcks.size()>=x.quorum,
                "report from a configuration never activated by RSU");
            auto proof=M::validate_report(g_crypto,m,x.policy,{});
            M::Message ack;ack.kind=M::ACK;ack.round=r;ack.epoch=x.policy.epoch;ack.from=g_rsu;ack.to=x.policy.leader;
            ack.body=M::packstr({x.configHash,proof.reportDigest});
            ev(r,"rsu_verified_qc_and_evidence",g_rsu,std::to_string(proof.members.size()));send(ack);
        }else if(m.kind==M::ACK && receiver==x.policy.leader && sender==g_rsu && x.reportSent){
            M::need(M::unpack(m.body)==std::vector<M::Bytes>({M::raw(x.configHash),M::raw(x.activeReportDigest)}),"ACK digest mismatch");
            x.acked=true;x.ackAt=Simulator::Now().GetSeconds();ev(r,"rsu_ack_verified_before_deadline",receiver);
        }
    }catch(const std::exception& e){g_invalid++;ev(r,"rejected_invalid_protocol",receiver,std::to_string(id));}
}
/* ---- Stage 9.8.1 PHY/MAC trace plumbing ----------------------------------
 * A frame is attributed to a (receiver,sender) pair by peeking the 802.11 MAC
 * header of the PSDU that ns-3 hands to the trace source. This is a genuine
 * PHY/MAC measurement; it does not consult the protocol's own bookkeeping.
 */
uint8_t node_from_path(const std::string& path){
    const auto pos=path.find("/NodeList/");
    if(pos==std::string::npos)return 0;
    size_t i=pos+10;size_t j=i;
    while(j<path.size()&&std::isdigit(static_cast<unsigned char>(path[j])))++j;
    if(j==i)return 0;
    const auto index=std::stoul(path.substr(i,j-i));
    return index<g_nodeIDs.size()?g_nodeIDs[index]:0;
}
bool link_of(const Ptr<const Packet>& packet,uint8_t& sender,uint32_t& bytes){
    if(!packet)return false;
    Ptr<Packet> copy=packet->Copy();
    if(copy->GetSize()<24)return false;
    WifiMacHeader header;
    try{ if(copy->PeekHeader(header)==0)return false; }catch(...){return false;}
    const auto found=g_macNode.find(header.GetAddr2());
    if(found==g_macNode.end())return false;
    sender=found->second;bytes=uint32_t(copy->GetSize());return true;
}
std::string fixed3(double d){std::ostringstream o;o<<std::fixed<<std::setprecision(3)<<d;return o.str();}
void phy_rx_begin(std::string path,Ptr<const Packet> packet,RxPowerWattPerChannelBand power){
    if(!g_phyTrace)return;
    const uint8_t receiver=node_from_path(path);if(!receiver)return;
    uint8_t sender=0;uint32_t bytes=0;
    if(!link_of(packet,sender,bytes))return;
    double watt=0.0;for(const auto& band:power)watt+=band.second;
    const double dbm=watt>0?10.0*std::log10(watt*1000.0):-999.0;
    g_phyFrames<<fixed6(Simulator::Now().GetSeconds())<<",BEGIN,"<<M::node(receiver)<<','
        <<M::node(sender)<<','<<bytes<<','<<fixed3(dbm)<<",,,,\n";
}
void phy_sinr(std::string path,Ptr<const Packet> packet,uint16_t,WifiTxVector,MpduInfo,
              SignalNoiseDbm signalNoise,uint16_t){
    if(!g_phyTrace)return;
    const uint8_t receiver=node_from_path(path);if(!receiver)return;
    uint8_t sender=0;uint32_t bytes=0;
    if(!link_of(packet,sender,bytes))return;
    g_phyFrames<<fixed6(Simulator::Now().GetSeconds())<<",SINR,"<<M::node(receiver)<<','
        <<M::node(sender)<<','<<bytes<<",,"<<fixed3(signalNoise.signal)<<','
        <<fixed3(signalNoise.noise)<<','<<fixed3(signalNoise.signal-signalNoise.noise)<<",\n";
}
void phy_drop(std::string path,Ptr<const Packet> packet,WifiPhyRxfailureReason reason){
    if(!g_phyTrace)return;
    const uint8_t receiver=node_from_path(path);if(!receiver)return;
    uint8_t sender=0;uint32_t bytes=0;
    if(!link_of(packet,sender,bytes))return;
    std::ostringstream why;why<<reason;
    g_phyFrames<<fixed6(Simulator::Now().GetSeconds())<<",DROP,"<<M::node(receiver)<<','
        <<M::node(sender)<<','<<bytes<<",,,,"<<why.str()<<'\n';
}
void connect_phy_traces(){
    for(size_t i=0;i<g_nodeIDs.size();i++){
        auto device=DynamicCast<WifiNetDevice>(g_nodes.Get(i)->GetDevice(0));
        if(!device)continue;
        g_macNode[device->GetMac()->GetAddress()]=g_nodeIDs[i];
    }
    if(!g_phyTrace)return;
    Config::Connect("/NodeList/*/DeviceList/*/Phy/PhyRxBegin",
        MakeCallback(&phy_rx_begin));
    Config::Connect("/NodeList/*/DeviceList/*/Phy/MonitorSnifferRx",
        MakeCallback(&phy_sinr));
    Config::Connect("/NodeList/*/DeviceList/*/Phy/PhyRxDrop",
        MakeCallback(&phy_drop));
}
void write_calibration_tables(){
    for(unsigned r=0;r<4;r++){
        const auto& rd=g_rounds[r];
        const bool acked=rd.acked;
        g_outcomes<<r<<','<<M::node(rd.policy.leader)<<','<<fixed6(rd.start)<<','
            <<fixed6(rd.cutoff)<<','<<fixed6(rd.deadline)<<','<<rd.receivedStates.size()<<','
            <<rd.policy.minEvidence<<','<<rd.receivedVotes.size()<<','<<(rd.proposed?1:0)<<','
            <<(rd.reportSent?1:0)<<','
            <<(acked?fixed6(rd.ackAt):std::string())<<','
            <<(acked?fixed3((rd.ackAt-rd.start)*1000.0):std::string())<<','
            <<(acked?1:0)<<','<<((acked&&rd.ackAt<=rd.deadline+1e-9)?1:0)<<','
            <<rd.configHash<<'\n';
    }
    for(unsigned r=0;r<4;r++){
        const auto& rd=g_rounds[r];
        for(auto member:rd.policy.committee){
            const auto heard=g_probeHeard.find({r,member});
            const unsigned count=heard==g_probeHeard.end()?0u:unsigned(heard->second.size());
            const unsigned own=g_probeSent.count({r,member})?1u:0u;
            const unsigned opportunities=19; // historical 20-vehicle denominator; actual N below
            const unsigned eligible=g_fleetSize==20?opportunities:g_fleetSize-1;
            const unsigned sentOthers=g_probeTxRound[r]-own;
            g_probeObs<<r<<','<<M::node(member)<<','<<g_probeTxRound[r]<<','<<count<<','
                <<eligible<<','<<fixed6(double(count)/double(eligible))<<','
                <<(g_feedback[r].count(member)?1:0)<<','
                <<sentOthers<<','<<fixed6(sentOthers?double(count)/double(sentOthers):0.0)<<'\n';
        }
    }
}
void socket_rx(Ptr<Socket> socket){
    int self=-1;for(size_t i=0;i<g_sockets.size();++i)if(socket==g_sockets[i]){self=int(i);break;}
    if(self<0)return;
    const uint8_t receiver=g_nodeIDs[self];Address address;Ptr<Packet> pkt;
    while((pkt=socket->RecvFrom(address))){
        if(!InetSocketAddress::IsMatchingType(address))continue;
        auto sender=node_by_ip(InetSocketAddress::ConvertFrom(address).GetIpv4());if(!sender)continue;
        if(pkt->GetSize()==INIT_PROBE_BYTES){
            uint8_t b[INIT_PROBE_BYTES];pkt->CopyData(b,INIT_PROBE_BYTES);
            if(b[0]=='M'&&b[1]=='9'&&b[2]=='4'&&b[3]=='P'
                    &&b[4]==sender&&b[5]==receiver){
                g_initProbesRx++;
                g_initEvents<<fixed6(Simulator::Now().GetSeconds())<<",RX,"<<M::node(sender)
                   <<','<<M::node(receiver)<<','<<unsigned(b[6])<<",DELIVERED,"
                   <<INIT_PROBE_BYTES<<'\n';
            }
            continue;
        }
        if(pkt->GetSize()<HEADER)continue;
        M::Bytes b(pkt->GetSize());pkt->CopyData(b.data(),b.size());
        size_t p=0;auto magic=M::get32(b,p),id=M::get32(b,p);auto frag=M::get16(b,p),total=M::get16(b,p);
        uint8_t kind=b[p++];p++;auto length=M::get16(b,p);
        if(magic!=WIRE_MAGIC||(kind!=1&&kind!=2)||length!=b.size()-HEADER||total==0||total>200||frag>=total)continue;
        const uint8_t descriptor=b[13],roundHeader=descriptor>>1,codec=descriptor&1;
        if(kind==2 && (roundHeader>=4||sender!=g_rounds[roundHeader].policy.leader))continue;
        g_rxFrags++;g_rxfrag<<fixed6(Simulator::Now().GetSeconds())<<','<<id<<','<<M::node(receiver)<<','<<M::node(sender)<<','<<frag<<','<<total<<','<<b.size()<<'\n';
        const auto key=std::make_pair(id,receiver);auto& re=g_parts[key];
        if(re.got.empty()){re.got.resize(total,false);re.fragments.resize(total);re.type=kind;
            re.codec=kind==2?codec:0;re.round=kind==2?roundHeader:0;}
        if(re.got.size()!=total||re.type!=kind||(kind==2&&(re.codec!=codec||re.round!=roundHeader)))continue;
        if(kind==2){
            g_seenProposal[{roundHeader,receiver}]=id;
            auto hash=g_crypto.hashhex(b);auto file=air_file(b);
            g_airRx<<fixed6(Simulator::Now().GetSeconds())<<','<<id<<','<<unsigned(roundHeader)<<','<<M::node(receiver)
               <<','<<M::node(sender)<<','<<frag<<','<<total<<','<<unsigned(codec)<<','<<hash<<','<<b.size()<<','<<file<<'\n';
        }
        if(re.completed||re.got[frag])continue;
        re.fragments[frag]=M::Bytes(b.begin()+p,b.end());re.got[frag]=true;
        if(!std::all_of(re.got.begin(),re.got.end(),[](bool v){return v;}))continue;
        re.completed=true;M::Bytes complete;for(auto& x:re.fragments)complete.insert(complete.end(),x.begin(),x.end());
        unsigned decompressDelay=0;
        if(kind==2){
            try{
                size_t o=0;auto rawSize=M::get32(complete,o);
                M::need(rawSize>=79&&rawSize<=100000&&complete.size()>=o+32,"bad bounded proposal envelope");
                M::Bytes checksum(complete.begin()+o,complete.begin()+o+32);o+=32;
                M::Bytes payload(complete.begin()+o,complete.end());
                if(codec){macc96::Zlib z;complete=z.inflate(payload,rawSize);decompressDelay=g_decompressUs;}
                else complete=std::move(payload);
                M::need(complete.size()==rawSize&&g_crypto.hash(complete)==checksum,"evidence wire SHA mismatch");
                ev(roundHeader,"evidence_reassembled",receiver,std::to_string(id));
            }catch(const std::exception& err){g_invalid++;ev(roundHeader,"invalid_compressed_evidence",receiver,std::to_string(id));return;}
        }
        // The reassembled message is cryptographically validated after a
        // modeled verification delay, not merely assumed valid on delivery.
        auto path=file_for(complete);const auto hash=g_crypto.hashhex(complete);
        const double completed=Simulator::Now().GetSeconds();
        unsigned verifyCount=1;
        if(complete.size()>=6 && (complete[5]==M::PROPOSAL||complete[5]==M::REPORT)){
            verifyCount=17; // historical fixed service model
            if(g_dynamicVerifyCount && complete.size()>=79){
                // Model one signature per outer message, embedded state and
                // report ballot. The real cryptographic validation still
                // takes place in accept_authenticated; this is CPU service time.
                try{
                    const bool report=complete[5]==M::REPORT;
                    const auto parts=M::unpack(M::Bytes(complete.begin()+15,complete.end()-64));
                    if(parts.size()==(report?7u:6u)){
                        const auto states=M::unpack(parts.at(5)).size();
                        const auto votes=report?M::unpack(parts.at(6)).size():0u;
                        if(states<=g_fleetSize && votes<=4)verifyCount=unsigned(1+states+votes);
                    }
                }catch(const std::exception&){ /* malformed body: legacy service budget, later reject */ }
            }
        }
        const double verified=completed+double(g_verifyUs*verifyCount+decompressDelay)/1e6;
        int rr=(complete.size()>=7?complete[6]:255);
        g_rx<<fixed6(completed)<<','<<fixed6(verified)<<','<<id<<','<<rr<<','<<(complete.size()>5?int(complete[5]):0)<<','
            <<M::node(receiver)<<','<<M::node(sender)<<','<<hash<<','<<complete.size()<<','<<path<<'\n';
        Simulator::Schedule(MicroSeconds(g_verifyUs*verifyCount+decompressDelay),&accept_authenticated,receiver,sender,id,complete);
    }
}
}
int main(int argc,char** argv){
    std::string rounds,states,keys,mobility,out,runToken,schedule,initMode="cold",schedulePolicy="burst";
    std::string studyScheme="cost",attack="none",channelModel="baseline",preflightArpFanout="leader";
    uint32_t shadowSeed=1;double nakagamiM=1.5,shadowSigmaDb=5.,shadowRho=0.88,shadowStepMs=200.;
    double rsuX=500,rsuY=2,power=27,exponent=2.0;
    uint32_t seed=1,run=1,chunk=900,signUs=50,verifyUs=90,preflightLeadMs=2000;
    double chunkGap=2.0;bool pcap=true;
    std::string evidenceTransport="compressed_broadcast";
    uint32_t compressCostUs=100,decompressCostUs=30,nackMergeMs=6;
    std::string forceLeaderPlan;bool phyTrace=true;int32_t assignStreams=-1;
    uint32_t fleetSize=20,stateQuorum=13,collectionMs=80,deadlineMs=420,policySeed=1;
    bool dynamicVerifyCount=false;
    CommandLine cmd(__FILE__);
    cmd.AddValue("rounds","Stage9.3 online rounds.csv",rounds);
    cmd.AddValue("states","Stage9.3 online states.csv",states);
    cmd.AddValue("keys","Stage9.3 TEST_ONLY private/public keys CSV",keys);
    cmd.AddValue("mobility","Stage8 SUMO mobility trace",mobility);
    cmd.AddValue("out","Native output directory",out);
    cmd.AddValue("rsuX","RSU x meters",rsuX);cmd.AddValue("rsuY","RSU y meters",rsuY);
    cmd.AddValue("seed","Radio seed",seed);cmd.AddValue("run","Radio RNG run",run);
    cmd.AddValue("channelModel","baseline/nakagami/correlated",channelModel);
    cmd.AddValue("nakagamiM","Nakagami m-shape for C1",nakagamiM);
    cmd.AddValue("shadowSeed","Exogenous correlated field realization seed",shadowSeed);
    cmd.AddValue("shadowSigmaDb","Per-link shadow sigma dB",shadowSigmaDb);
    cmd.AddValue("shadowRho","AR1 correlation per slot",shadowRho);
    cmd.AddValue("shadowStepMs","Shadow slot size ms",shadowStepMs);
    cmd.AddValue("txPowerDbm","Transmission power",power);
    cmd.AddValue("pathLossExponent","LogDistance propagation exponent",exponent);
    cmd.AddValue("chunkBytes","Application fragment size",chunk);
    cmd.AddValue("chunkGapMs","Application fragment send gap",chunkGap);
    cmd.AddValue("signCostUs","Assumed Ed25519 signing cost in simulated microseconds",signUs);
    cmd.AddValue("verifyCostUs","Assumed Ed25519 verify cost in simulated microseconds",verifyUs);
    cmd.AddValue("pcap","Record 802.11p PCAP",pcap);
    cmd.AddValue("runToken","32 lowercase hex run token",runToken);
    cmd.AddValue("schedule","Stage94 schedule.csv (80 timed vehicle actions)",schedule);
    cmd.AddValue("initMode","cold or preflight, charged on-channel UDP probes",initMode);
    cmd.AddValue("schedulePolicy","burst or spread schedule label",schedulePolicy);
    cmd.AddValue("preflightLeadMs","probe initialization lead time in ms",preflightLeadMs);
    cmd.AddValue("preflightArpFanout","leader or committee: L2 neighbour warming scope",preflightArpFanout);
    cmd.AddValue("studyScheme","fixed, score, cost_legacy or cost: fixed quorum",studyScheme);
    unsigned switchBytes=1500,hysteresisBytes=300,gainMultiplierBytes=24000,maxSwitchRequests=0;
    cmd.AddValue("maxSwitchRequests","Cap online switch requests per run (0: unlimited, 1: at most one)",maxSwitchRequests);
    cmd.AddValue("selectorSwitchBytes","TRAIN-CALIBRATED switching control bytes",switchBytes);
    cmd.AddValue("selectorHysteresisBytes","Additional decision hysteresis in B",hysteresisBytes);
    cmd.AddValue("selectorGainMultiplierBytes","Heuristic score-to-B multiplier, not measured bytes",gainMultiplierBytes);
    cmd.AddValue("attack","none or signed_false_aggregate (aggregation only)",attack);
    cmd.AddValue("evidenceTransport","raw_unicast, compressed_broadcast, nack_selective, nack_fallback",evidenceTransport);
    cmd.AddValue("compressCostUs","Modeled compression CPU microseconds",compressCostUs);
    cmd.AddValue("decompressCostUs","Modeled decompression CPU microseconds",decompressCostUs);
    cmd.AddValue("nackMergeMs","NACK regrouping delay for shared retransmission",nackMergeMs);
    cmd.AddValue("fleetSize","Actual active fleet size (4..20; RSU ID reserved)",fleetSize);
    cmd.AddValue("stateQuorum","Required signed vehicle states, independent of committee QC",stateQuorum);
    cmd.AddValue("collectionMs","Collection freeze window, 40..120 ms",collectionMs);
    cmd.AddValue("deadlineMs","Certification window, 360..440 ms",deadlineMs);
    cmd.AddValue("policySeed","Independent deterministic policy seed",policySeed);
    cmd.AddValue("dynamicVerifyCount","Model service time from number of embedded signatures",dynamicVerifyCount);
    cmd.AddValue("forceLeaderPlan","Offline counterfactual: one node name repeated, or four comma-separated names",forceLeaderPlan);
    cmd.AddValue("phyTrace","Per-frame PHY power/SINR/drop-reason traces",phyTrace);
    cmd.AddValue("assignStreams","Explicit base stream for PHY and channel RNGs (-1 keeps default order dependence)",assignStreams);
    cmd.Parse(argc,argv);
    if(rounds.empty()||states.empty()||keys.empty()||mobility.empty()||out.empty()||
       !std::isfinite(rsuX)||!std::isfinite(rsuY)||!std::isfinite(power)||
       (channelModel!="baseline"&&channelModel!="nakagami"&&channelModel!="correlated")||
       shadowSeed<1 || !std::isfinite(nakagamiM)||nakagamiM<0.5||nakagamiM>20 ||
       !std::isfinite(shadowSigmaDb)||shadowSigmaDb<0||shadowSigmaDb>20 ||
       !std::isfinite(shadowRho)||shadowRho<0||shadowRho>0.999 ||
       !std::isfinite(shadowStepMs)||shadowStepMs<20||shadowStepMs>1000 ||
       exponent<1.5||exponent>5.0||chunk<64||chunk>1200||chunkGap<0.5||chunkGap>20.0||
       signUs>10000||verifyUs>10000||schedule.empty()||
       (initMode!="cold"&&initMode!="preflight")||
       (preflightArpFanout!="leader"&&preflightArpFanout!="committee")||
       (schedulePolicy!="burst"&&schedulePolicy!="spread")||
       !macc98select::valid_mode(studyScheme) ||
        fleetSize<4||fleetSize>20||stateQuorum<1||stateQuorum>fleetSize||
        collectionMs<40||collectionMs>120||deadlineMs<360||deadlineMs>440||
        (!forceLeaderPlan.empty()&&studyScheme!="fixed")||
        maxSwitchRequests>1||
        (maxSwitchRequests!=0&&!forceLeaderPlan.empty())||
       (attack!="none"&&!(studyScheme=="aggregation"&&attack=="signed_false_aggregate"))||
       preflightLeadMs<1800||preflightLeadMs>3500||
       std::set<std::string>({"raw_unicast","compressed_broadcast","nack_selective","nack_fallback"}).count(evidenceTransport)!=1||
       compressCostUs>10000||decompressCostUs>10000||nackMergeMs<1||nackMergeMs>20||switchBytes>500000||
       hysteresisBytes>100000||gainMultiplierBytes>1000000){
        std::cerr<<"Stage93 requires --rounds --states --keys --mobility --out and safe parameters\n";return 2;
    }
    if(!runToken.empty()){if(runToken.size()!=32||!std::all_of(runToken.begin(),runToken.end(),[](char c){return(c>='0'&&c<='9')||(c>='a'&&c<='f');})){std::cerr<<"bad run token\n";return 2;}}
    g_chunkBytes=chunk;g_gapMs=chunkGap;g_signUs=signUs;g_verifyUs=verifyUs;
    g_initMode=initMode;g_schedulePolicy=schedulePolicy;g_preflightLeadMs=preflightLeadMs;
    g_preflightArpFanout=preflightArpFanout;
    g_scheme=studyScheme;g_attack=attack;g_transport=evidenceTransport;
    g_channelModel=channelModel;g_nakagamiM=nakagamiM;g_shadowSeed=shadowSeed;
    g_shadowSigma=shadowSigmaDb;g_shadowRho=shadowRho;g_shadowStepMs=shadowStepMs;
    g_compressUs=compressCostUs;g_decompressUs=decompressCostUs;g_nackMergeMs=nackMergeMs;
    g_phyTrace=phyTrace;g_assignStreams=int64_t(assignStreams);
    g_switchCostBytes=switchBytes;g_hysteresisBytes=hysteresisBytes;
    g_gainMultiplierBytes=gainMultiplierBytes;
    g_maxSwitchRequests=maxSwitchRequests;
    g_fleetSize=fleetSize;g_stateQuorum=stateQuorum;g_collectionMs=collectionMs;
    g_deadlineMs=deadlineMs;g_policySeed=policySeed;g_dynamicVerifyCount=dynamicVerifyCount;
    std::vector<std::string> forcedNames;
    if(!forceLeaderPlan.empty()){
        for(auto& token:split(forceLeaderPlan,','))forcedNames.push_back(token);
        if(forcedNames.size()!=1&&forcedNames.size()!=4){
            std::cerr<<"forceLeaderPlan needs 1 or 4 node names\n";return 2;}
    }
    RngSeedManager::SetSeed(seed);RngSeedManager::SetRun(run);
    try{
        g_out=fs::absolute(out);fs::create_directories(g_out/"signed_payloads");fs::create_directories(g_out/"air_frames");
        for(uint8_t u=1;u<=g_fleetSize;u++)g_nodeIDs.push_back(u);
        g_nodeIDs.push_back(g_rsu);
        std::sort(g_nodeIDs.begin(),g_nodeIDs.end(),[](uint8_t a,uint8_t b){return M::node(a)<M::node(b);});
        for(size_t i=0;i<g_nodeIDs.size();i++)g_nodeIndex[g_nodeIDs[i]]=int(i);
        load_keys(keys);load_rounds(rounds,rsuX,rsuY);load_states(states);load_schedule(schedule);
        if(!forcedNames.empty()){
            const auto& members=g_rounds[0].policy.committee;
            for(unsigned r=0;r<4;r++){
                const auto& chosen=forcedNames.size()==1?forcedNames[0]:forcedNames[r];
                const uint8_t uid=M::node_id(chosen);
                M::need(std::find(members.begin(),members.end(),uid)!=members.end(),
                        "forced leader outside the fixed committee");
                g_forcedPlan[r]=uid;
            }
            // The plan is an offline experimental input. Only the initial
            // role is installed now; subsequent roles are bound at +455 ms
            // by choose_next, so a shared prefix has the same runtime history.
            auto& rd=g_rounds[0];rd.policy.leader=g_forcedPlan[0];
            rd.configHash=g_crypto.hashhex(configuration(rd));
            rd.policy.configHash=rd.configHash;
            g_forced=true;
        }
        g_nodes.Create(g_nodeIDs.size());double lastMobility=0;
        load_mobility(mobility,lastMobility);
        M::need(lastMobility>=g_rounds[3].deadline,"SUMO mobility shorter than 4 rounds");
        g_positions.at(idx(g_rsu))->SetPosition(Vector(rsuX,rsuY,0));
        auto open=[](std::ofstream& stream,const char* name,const char* head){stream.open(g_out/name);M::need(bool(stream),std::string("cannot write ")+name);stream<<head<<'\n';};
        open(g_tx,"tx_messages.csv","time_s,id,round,kind,source,target,sha256,bytes,file");
        open(g_rx,"rx_messages.csv","complete_s,verified_s,id,round,kind,receiver,source,sha256,bytes,file");
        open(g_local,"local_messages.csv","ready_s,id,round,kind,source,target,sha256,bytes,file");
        open(g_txfrag,"tx_fragments.csv","time_s,id,source,target,fragment,total,app_wire_bytes");
        open(g_rxfrag,"rx_fragments.csv","time_s,id,receiver,source,fragment,total,app_wire_bytes");
        open(g_events,"online_events.csv","time_s,round,event,node,detail");
        open(g_initEvents,"initialization_events.csv","time_s,direction,source,target,attempt,status,udp_payload_bytes");
        open(g_airTx,"evidence_frames_tx.csv","time_s,id,round,source,target,fragment,total,codec,phase,sha256,bytes,file");
        open(g_airRx,"evidence_frames_rx.csv","time_s,id,round,receiver,source,fragment,total,codec,sha256,bytes,file");
        open(g_recovery,"recovery_events.csv","time_s,round,requester,phase,proposal_id,missing,status");
        open(g_roles,"runtime_roles.csv","round,start_s,membership_epoch,leader_view,leader,config_sha256,activation_tx_s");
        open(g_decisionsOut,"online_decisions.csv","from_round,to_round,decision_s,old_leader,new_leader,old_score,new_score,estimated_gain_bytes,estimated_switch_bytes,switched,best_candidate,best_candidate_score,best_gain_bytes,gate_bytes,blocked_by");
        open(g_outcomes,"round_outcomes.csv","round,leader,round_start_s,cutoff_s,deadline_s,states_collected,states_required,votes_received,proposed,report_sent,ack_s,ack_latency_ms,acked,timely,config_hash");
        open(g_probeObs,"probe_observations.csv","round,candidate,probes_transmitted,probe_heard,opportunities,probe_ratio,feedback_received,actually_sent_other_probes,diagnostic_ratio_sent");
        if(g_phyTrace)open(g_phyFrames,"phy_frames.csv","time_s,event,receiver,sender,frame_bytes,rx_power_dbm,signal_dbm,noise_dbm,sinr_db,reason");
        YansWifiChannelHelper channel;channel.SetPropagationDelay("ns3::ConstantSpeedPropagationDelayModel");
        channel.AddPropagationLoss("ns3::LogDistancePropagationLossModel","Exponent",DoubleValue(exponent));
        if(g_channelModel=="nakagami"){
            channel.AddPropagationLoss("ns3::NakagamiPropagationLossModel",
                "m0",DoubleValue(g_nakagamiM),"m1",DoubleValue(g_nakagamiM),
                "m2",DoubleValue(g_nakagamiM));
        }else if(g_channelModel=="correlated"){
            Macc98CorrelatedShadowingLossModel::Configure(g_shadowSeed,g_shadowRho);
            (void)Macc98CorrelatedShadowingLossModel::GetTypeId();
            channel.AddPropagationLoss("ns3::Macc98CorrelatedShadowingLossModel",
                "SigmaDb",DoubleValue(g_shadowSigma),"StepMs",DoubleValue(g_shadowStepMs));
        }
        YansWifiPhyHelper phy;auto physChannel=channel.Create();phy.SetChannel(physChannel);phy.Set("TxPowerStart",DoubleValue(power));phy.Set("TxPowerEnd",DoubleValue(power));
        Wifi80211pHelper wifi=Wifi80211pHelper::Default();
        wifi.SetRemoteStationManager("ns3::ConstantRateWifiManager","DataMode",StringValue("OfdmRate6MbpsBW10MHz"),
                                      "ControlMode",StringValue("OfdmRate6MbpsBW10MHz"));
        NqosWaveMacHelper mac=NqosWaveMacHelper::Default();NetDeviceContainer dev=wifi.Install(phy,mac,g_nodes);
        InternetStackHelper internet;internet.Install(g_nodes);
        Ipv4AddressHelper ip;ip.SetBase("10.93.0.0","255.255.0.0");auto iface=ip.Assign(dev);
        for(size_t i=0;i<g_nodeIDs.size();i++){
            g_ips.push_back(iface.GetAddress(i));auto s=Socket::CreateSocket(g_nodes.Get(i),UdpSocketFactory::GetTypeId());
            s->SetAllowBroadcast(true);
            M::need(s->Bind(InetSocketAddress(Ipv4Address::GetAny(),PORT))>=0,"UDP bind failed");
            s->SetRecvCallback(MakeCallback(&socket_rx));g_sockets.push_back(s);
        }
        if(pcap)phy.EnablePcapAll((g_out/"online-80211p").string(),true);
        // Stage 9.8.1: pin PHY and channel streams when requested, so that a
        // configuration change cannot silently re-map random streams to other
        // objects (ns-3 assigns streams in creation order by default).
        if(g_assignStreams>=0){
            const int64_t used=wifi.AssignStreams(dev,g_assignStreams);
            M::need(used>0,"explicit PHY stream assignment did not reach any device");
            channel.AssignStreams(physChannel,g_assignStreams+1000);
        }
        connect_phy_traces();
        schedule_preflight();
        // Same authenticated candidate probes in ALL policy arms, even Fixed.
        // Probes use real 802.11p and compete for airtime; none is free.
        // Initial configuration is known at preparation; ALL subsequent
        // leaders are selected during the simulated run, from radio feedback.
        Simulator::Schedule(Seconds(g_rounds[0].start-0.55),&create_prepare,0);
        for(unsigned r=0;r<4;r++){
            auto& plan=g_rounds[r];
            // Stage97 sends real prepare/ack/activate control through radio.
            // No vehicle uses future global role tables for state dispatch.
            for(uint8_t car=1;car<=g_fleetSize;car++){
                Simulator::Schedule(Seconds(plan.start+0.215+double(car-1)*0.002),
                    &issue_link_probe,r,car);
            }
            for(auto member:plan.policy.committee){
                Simulator::Schedule(Seconds(plan.start+0.330+double(member%4)*0.003),
                    &issue_link_feedback,r,member);
            }
            // Forced branches execute the same runtime role-transition path.
            // Only the action is overridden, never the radio or protocol state.
            if(r<3)Simulator::Schedule(Seconds(plan.start+0.455),&choose_next,r);
            for(auto& [uid,s]:plan.trace){
                Simulator::Schedule(Seconds(plan.start+s.sendOffsetMs/1000.),&create_state,r,uid);
            }
            Simulator::Schedule(Seconds(plan.cutoff),&collect_close,r);
            if(g_scheme!="direct"&&g_scheme!="aggregation"&&
               (g_transport=="nack_selective"||g_transport=="nack_fallback")){
                for(auto member:plan.policy.committee)if(member!=plan.policy.leader){
                    // Receiver-owned timer after announced collection cutoff.
                    // No receiver may inspect leader's proposal state.
                    Simulator::Schedule(Seconds(plan.cutoff+0.080+(unsigned(member)*3%13)/1000.),
                        &issue_nack,r,member,std::string("1"));
                    Simulator::Schedule(Seconds(plan.cutoff+0.150+(unsigned(member)*7%13)/1000.),
                        &issue_nack,r,member,std::string("2"));
                    if(g_transport=="nack_fallback")Simulator::Schedule(
                        Seconds(plan.cutoff+0.235+(unsigned(member)*5%11)/1000.),
                        &issue_nack,r,member,std::string("F"));
                }
            }
        }
        Simulator::Stop(Seconds(g_rounds[3].deadline+0.25));
        Simulator::Run();Simulator::Destroy();
        g_tx.flush();g_rx.flush();g_local.flush();g_txfrag.flush();g_rxfrag.flush();g_events.flush();g_initEvents.flush();
        g_airTx.flush();g_airRx.flush();g_recovery.flush();g_roles.flush();g_decisionsOut.flush();
        if(g_phyTrace)g_phyFrames.flush();
        write_calibration_tables();g_outcomes.flush();g_probeObs.flush();
        unsigned successful=0;for(auto& r:g_rounds){
            if(g_scheme=="direct"){
                if(r.directOnTime.size()>=r.policy.minEvidence)successful++;
            }else if(g_scheme=="aggregation"){
                if(r.serviceDelivered)successful++;
            }else if(r.acked)successful++;
        }
        std::ofstream o(g_out/"native_run.json");
        o<<"{\n  \"simulator\": \"ns-3\",\n  \"wireless\": \"802.11p OCB 10 MHz\",\n"
         <<"  \"mode\": \""<<((g_scheme=="direct"||g_scheme=="aggregation")?"service_reference_signed_only":"online_runtime_ed25519")<<"\",\n  \"ns3_expected_release\": \"3.38\",\n"
         <<"  \"run_token\": \""<<runToken<<"\",\n  \"node_count\": "<<g_fleetSize+1<<",\n"
         <<"  \"online_signatures\": true,\n  \"presigned_qc\": false,\n"
         <<"  \"seed\": "<<seed<<",\n  \"rng_run\": "<<run<<",\n"
         <<"  \"rsu_x_cm\": "<<std::llround(rsuX*100)<<",\n  \"rsu_y_cm\": "<<std::llround(rsuY*100)<<",\n"
         <<"  \"collection_window_ms\": "<<g_collectionMs<<",\n  \"consensus_deadline_ms\": "<<g_deadlineMs<<",\n"
         <<"  \"state_quorum\": "<<g_stateQuorum<<",\n  \"policy_seed\": "<<g_policySeed<<",\n"
         <<"  \"dynamic_verify_count\": "<<(g_dynamicVerifyCount?"true":"false")<<",\n"
         <<"  \"path_loss_exponent\": "<<exponent<<",\n  \"tx_power_dbm\": "<<power<<",\n"
         <<"  \"sign_cost_us_assumed\": "<<signUs<<",\n  \"verify_cost_us_assumed\": "<<verifyUs<<",\n"
         <<"  \"chunk_bytes\": "<<g_chunkBytes<<",\n"
         <<"  \"chunk_gap_ms\": "<<g_gapMs<<",\n"
         <<"  \"app_fragment_tx_bytes\": "<<g_txBytes<<",\n  \"app_fragment_tx_count\": "<<g_txFrags<<",\n"
         <<"  \"app_fragment_rx_count\": "<<g_rxFrags<<",\n  \"invalid_signed_or_protocol_messages\": "<<g_invalid<<",\n"

         <<"  \"stage95_scheme\": \""<<g_scheme<<"\",\n"
         <<"  \"stage95_security_class\": \""<<((g_scheme=="direct"||g_scheme=="aggregation")?"SERVICE_REFERENCE_NO_QUORUM":"QUORUM_CERTIFIED")<<"\",\n"
         <<"  \"stage95_quorum_threshold\": "<<g_rounds[0].quorum<<",\n"
         <<"  \"stage95_committee_size\": "<<g_rounds[0].policy.committee.size()<<",\n"
         <<"  \"stage95_attack\": \""<<g_attack<<"\",\n"

         <<"  \"stage97_online_decisions\": "<<g_decisions<<",\n"
         <<"  \"stage97_leader_switches\": "<<g_switchCount<<",\n"
         <<"  \"stage97_feedback_rx\": "<<g_feedbackRx<<",\n"
         <<"  \"stage98_channel_model\": \""<<g_channelModel<<"\",\n"
         <<"  \"stage98_nakagami_m\": "<<g_nakagamiM<<",\n"
         <<"  \"stage98_shadow_seed\": "<<g_shadowSeed<<",\n"
         <<"  \"stage98_shadow_sigma_db\": "<<g_shadowSigma<<",\n"
         <<"  \"stage98_shadow_rho\": "<<g_shadowRho<<",\n"
         <<"  \"stage98_shadow_step_ms\": "<<g_shadowStepMs<<",\n"
         <<"  \"stage98_probe_tx\": "<<g_probeTx<<",\n"
         <<"  \"stage98_probe_rx\": "<<g_probeRx<<",\n"
         <<"  \"stage982_leader_feedback_semantics\": \"local_authenticated_or_radio_received\",\n"
         <<"  \"stage982_probe_denominator\": "<<g_fleetSize-1<<",\n"
         <<"  \"stage982_selector_switch_bytes\": "<<g_switchCostBytes<<",\n"
         <<"  \"stage982_selector_hysteresis_bytes\": "<<g_hysteresisBytes<<",\n"
         <<"  \"stage982_selector_gain_multiplier_bytes\": "<<g_gainMultiplierBytes<<",\n"
         <<"  \"stage97_membership_epoch\": 1,\n"
         // stage98/verify.py:157 requires this exact key; the author shipped
         // stage97_online_control here, so every native run failed its own
         // strict audit before writing a summary.
         <<"  \"stage98_online_control\": true,\n"
         <<"  \"stage96_transport\": \""<<g_transport<<"\",\n"
         <<"  \"stage96_codec\": \""<<(g_transport=="raw_unicast"?"RAW":"ZLIB_LEVEL6")<<"\",\n"
         <<"  \"stage96_evidence_original_bytes\": "<<g_evidenceOriginalBytes<<",\n"
         <<"  \"stage96_evidence_encoded_bytes\": "<<g_evidenceTransportBytes<<",\n"
         <<"  \"stage96_evidence_air_tx_bytes\": "<<g_evidenceAirTxBytes<<",\n"
         <<"  \"stage96_nack_tx\": "<<g_nackTx<<",\n"
         <<"  \"stage96_nack_rx\": "<<g_nackRx<<",\n"
         <<"  \"stage96_selective_retx_fragments\": "<<g_retxTx<<",\n"
         <<"  \"stage96_fallback_retx_fragments\": "<<g_fallbackTx<<",\n"
         <<"  \"stage96_compress_cost_us_assumed\": "<<g_compressUs<<",\n"
         <<"  \"stage96_decompress_cost_us_assumed\": "<<g_decompressUs<<",\n"
         <<"  \"service_goal_completed_rounds\": "<<successful<<",\n"
         <<"  \"stage94_initialization_mode\": \""<<g_initMode<<"\",\n"
         <<"  \"stage94_schedule_policy\": \""<<g_schedulePolicy<<"\",\n"
         <<"  \"stage94_preflight_lead_ms\": "<<g_preflightLeadMs<<",\n"
         <<"  \"stage98_preflight_arp_fanout\": \""<<g_preflightArpFanout<<"\",\n"
         <<"  \"stage98_preflight_pair_count\": "<<g_preflightPairCount<<",\n"
         <<"  \"stage981_forced_leader\": "<<(g_forced?"true":"false")<<",\n"
         <<"  \"stage981_forced_leader_plan\": \""<<(g_forced?(M::node(g_forcedPlan[0])+","+M::node(g_forcedPlan[1])+","+M::node(g_forcedPlan[2])+","+M::node(g_forcedPlan[3])):std::string("none"))<<"\",\n"
         <<"  \"stage981_phy_trace\": "<<(g_phyTrace?"true":"false")<<",\n"
         <<"  \"stage981_assign_streams\": "<<g_assignStreams<<",\n"
         <<"  \"stage94_probe_udp_tx_count\": "<<g_initProbesTx<<",\n"
         <<"  \"stage94_probe_udp_rx_count\": "<<g_initProbesRx<<",\n"
         <<"  \"stage94_probe_udp_tx_bytes\": "<<g_initProbeBytes<<",\n"
         <<"  \"ack_verified_rounds_native\": "<<(g_scheme=="direct"||g_scheme=="aggregation"?0:successful)<<",\n  \"per_round_acked\": [";
        for(int i=0;i<4;i++){if(i)o<<",";o<<(g_rounds[i].acked?"true":"false");}
        o<<"],\n";
        if(g_maxSwitchRequests){
            o<<"  \"stage982_max_switch_requests\": "<<g_maxSwitchRequests<<",\n"
             <<"  \"stage982_online_switch_requests\": "<<g_switchCount<<",\n";
        }
        o<<"  \"pcap_enabled\": "<<(pcap?"true":"false")<<"\n}\n";
        std::cout<<"Stage9.8.2 ns-3 complete: "<<successful<<"/4 service goals; scheme="<<g_scheme<<"\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<"Stage93 native error: "<<e.what()<<'\n';Simulator::Destroy();return 1;}
}
