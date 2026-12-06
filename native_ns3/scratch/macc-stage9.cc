/*
 * MACC-Platoon Stage 9 -- SUMO-grounded, causally RX-gated honest-case quorum.
 *
 * 20 vehicles, four rounds: SUMO state -> actual native UDP/802.11p
 * receptions -> committee proposal -> vote -> subset-matched certified report
 * -> roadside ACK. Every candidate signature and QC is pre-audited in Python;
 * ns-3 gates traffic on delivered messages and hashes; Python independently
 * re-audits actual receiver bytes after the run. No malicious online PKI.
 * Rerun results on a machine with native ns-3 3.47; never infer radio success
 * from a Python-only unit test.
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/mobility-module.h"
#include "ns3/internet-module.h"
#include "ns3/wifi-module.h"
#include "ns3/wave-module.h"
#include "ns3/yans-wifi-helper.h"
#include "ns3/udp-socket-factory.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cmath>
#include <iterator>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <filesystem>
#include <limits>

using namespace ns3;
namespace fs = std::filesystem;

namespace {
constexpr uint32_t MAGIC = 0x4d414343; // 'MACC'
constexpr uint8_t DATA = 1;
constexpr uint16_t PORT = 9099;
constexpr uint16_t HEADER_SIZE = 16;

struct Flow {
    uint32_t id = 0;
    double sendS = 0.;
    int source = -1;
    std::vector<int> recipients;
    bool broadcast = false;
    std::string tag;
    int round = 0;
    uint32_t voteMask = 0;
    std::vector<uint8_t> payload;
};

struct Reception {
    std::vector<std::vector<uint8_t>> fragments;
    std::vector<bool> got;
    bool complete = false;
};

std::vector<std::string> g_names;
std::map<std::string, int> g_ids;
std::vector<Flow> g_flows;
std::map<uint32_t, std::size_t> g_flowIndices;
std::map<std::pair<uint32_t,int>, Reception> g_rx;
NodeContainer g_nodes;
std::vector<Ptr<Socket>> g_sockets;
std::vector<Ipv4Address> g_ip;
std::vector<Ptr<ConstantPositionMobilityModel>> g_position;
std::ofstream g_tx;
std::ofstream g_delivered;
std::ofstream g_rxFragments;
fs::path g_deliveryDir;
uint32_t g_chunkSize = 900;
double g_gapMs = 1.5;
uint64_t g_appTxBytes = 0;
uint64_t g_appTxPackets = 0;
std::ofstream g_events;
std::set<uint32_t> g_started;
struct RoundPlan {
    int leader = -1;
    int rsu = -1;
    std::set<int> members;
    std::vector<int> committee;
    uint32_t proposal = 0;
    uint32_t ack = 0;
    uint32_t localState = 0;
    std::map<int,uint32_t> configFor;
    std::map<int,uint32_t> voteFor;
    std::map<uint32_t,uint32_t> reportForMask;
    std::set<int> statesSeen;
    std::set<int> configsSeen;
    std::set<int> proposalsSeen;
    std::set<int> votesSeen;
    std::set<int> voteStarted;
    bool proposalStarted = false;
    bool reportStarted = false;
    bool ackStarted = false;
    bool localStateSeen = false;
    bool ackReceived = false;
    double startS = -1.;
    double collectionEndS = -1.;
    double deadlineS = -1.;
    std::set<int> requiredStates;
};
std::map<int,RoundPlan> g_rounds;

bool WithinDeadline(int r) {
    return Simulator::Now().GetSeconds() <= g_rounds.at(r).deadlineS + 1e-9;
}

bool WithinCollection(int r) {
    return Simulator::Now().GetSeconds() <= g_rounds.at(r).collectionEndS + 1e-9;
}

void Event(int r, const std::string& op, const std::string& who, const std::string& detail="") {
    g_events << std::fixed << std::setprecision(6) << Simulator::Now().GetSeconds()
             << ',' << r << ',' << op << ',' << who << ',' << detail << '\n';
}


std::vector<std::string> Split(const std::string& value, char sep) {
    std::vector<std::string> parts;
    std::stringstream ss(value);
    std::string item;
    while (std::getline(ss, item, sep)) parts.push_back(item);
    return parts;
}

void AddU16(std::vector<uint8_t>& b, uint16_t x) {
    b.push_back(uint8_t(x >> 8)); b.push_back(uint8_t(x));
}
void AddU32(std::vector<uint8_t>& b, uint32_t x) {
    b.push_back(uint8_t(x >> 24)); b.push_back(uint8_t(x >> 16));
    b.push_back(uint8_t(x >> 8)); b.push_back(uint8_t(x));
}
uint16_t ReadU16(const std::vector<uint8_t>& b, size_t o) {
    return (uint16_t(b[o]) << 8) | b[o+1];
}
uint32_t ReadU32(const std::vector<uint8_t>& b, size_t o) {
    return (uint32_t(b[o]) << 24) | (uint32_t(b[o+1]) << 16)
           | (uint32_t(b[o+2]) << 8) | b[o+3];
}

const Flow& GetFlow(uint32_t id) {
    auto it = g_flowIndices.find(id);
    if (it == g_flowIndices.end()) throw std::runtime_error("unknown flow ID");
    return g_flows.at(it->second);
}

uint16_t SegmentCount(const Flow& f) {
    std::size_t n = (f.payload.size() + g_chunkSize - 1) / g_chunkSize;
    if (n == 0 || n > 400 || n > UINT16_MAX)
        throw std::runtime_error("flow has too many or zero chunks");
    return static_cast<uint16_t>(n);
}

void LoadWorkload(const std::string& filename) {
    std::ifstream inp(filename);
    if (!inp) throw std::runtime_error("cannot open signed bundle manifest");
    std::string line;
    if (!std::getline(inp,line)) throw std::runtime_error("manifest header missing");
    if (!line.empty() && line.back()=='\r') line.pop_back();
    if (line != "flow_id,round,tag,source,targets,send_s,vote_mask,payload_file,sha256,payload_bytes")
        throw std::runtime_error("wrong Stage9 bundle schema");
    fs::path root = fs::absolute(filename).parent_path();
    while (std::getline(inp,line)) {
        if (!line.empty() && line.back()=='\r') line.pop_back();
        if (line.empty()) continue;
        auto p = Split(line,',');
        if (p.size()!=10) throw std::runtime_error("bad Stage9 row width");
        Flow f;
        f.id=static_cast<uint32_t>(std::stoul(p[0]));
        f.round=std::stoi(p[1]);
        f.tag=p[2];
        f.voteMask=static_cast<uint32_t>(std::stoul(p[6]));
        f.sendS=p[5].empty() ? -1. : std::stod(p[5]);
        if (f.round<0 || f.round>3 || !std::isfinite(f.sendS) || f.sendS< -1.)
            throw std::runtime_error("wrong send time/round");
        if (!g_ids.count(p[3])) throw std::runtime_error("unknown sender: "+p[3]);
        f.source=g_ids.at(p[3]);
        f.broadcast=f.tag=="proposal";
        for (const auto& to: Split(p[4],';')) {
            if (!g_ids.count(to)) throw std::runtime_error("unknown receiver: "+to);
            f.recipients.push_back(g_ids.at(to));
        }
        if (f.recipients.empty()) throw std::runtime_error("no recipients");
        fs::path rel(p[7]);
        if (rel.empty() || rel.is_absolute() || *rel.begin()!="payloads" ||
            rel.string().find("..")!=std::string::npos)
            throw std::runtime_error("unsafe signed payload path");
        std::ifstream bin(root/rel,std::ios::binary);
        if (!bin) throw std::runtime_error("missing signed data");
        f.payload=std::vector<uint8_t>(std::istreambuf_iterator<char>(bin),{});
        if (f.payload.size()!=std::stoul(p[9])) throw std::runtime_error("wrong signed payload size");
        SegmentCount(f);
        if (g_flowIndices.count(f.id)) throw std::runtime_error("duplicate flow ID");
        g_flowIndices[f.id]=g_flows.size();
        g_flows.push_back(std::move(f));
    }
    if (g_flows.empty()) throw std::runtime_error("empty signed bundle");
    for (const auto& f:g_flows) {
        auto& p=g_rounds[f.round];
        p.rsu=g_ids.at("RSU");
        if (f.tag=="state" || f.tag=="local_state") {
            p.members.insert(f.source);
            if (f.tag=="local_state") { p.localState=f.id; p.leader=f.source; }
        } else if (f.tag=="config") {
            p.configFor[f.recipients.at(0)]=f.id;
            p.committee.push_back(f.recipients.at(0));
        } else if (f.tag=="proposal") p.proposal=f.id;
        else if (f.tag=="vote" || f.tag=="local_vote") p.voteFor[f.source]=f.id;
        else if (f.tag=="report") p.reportForMask[f.voteMask]=f.id;
        else if (f.tag=="ack") p.ack=f.id;
        else throw std::runtime_error("unknown Stage9 tag");
    }
    if (g_rounds.size()!=4) throw std::runtime_error("not four signed rounds");
    for (auto& [r,p]:g_rounds) {
        if (p.members.size()!=20 || p.configFor.size()!=4 ||
            p.voteFor.size()!=4 || p.reportForMask.size()!=3 ||
            p.leader<0 || p.proposal==0 || p.ack==0 || p.localState==0)
            throw std::runtime_error("incomplete 20/4/4 closed-loop round");
        if (p.configFor.count(p.leader)==0 || p.voteFor.count(p.leader)==0)
            throw std::runtime_error("collector missing its config/vote");
    }
}

void LoadMobility(const std::string& filename, double& lastTime) {
    std::ifstream inp(filename);
    if (!inp) throw std::runtime_error("cannot open SUMO mobility CSV");
    std::string line;
    if (!std::getline(inp, line)) throw std::runtime_error("mobility header missing");
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line != "time_s,node,x_m,y_m,speed_mps,active")
        throw std::runtime_error("unsupported mobility CSV columns");
    for (size_t i = 0; i < g_names.size(); ++i) {
        g_position.push_back(CreateObject<ConstantPositionMobilityModel>());
        g_nodes.Get(i)->AggregateObject(g_position.back());
        g_position.back()->SetPosition(Vector(1e7 + i*100., 0, 0));
    }
    std::map<std::pair<double,int>,bool> seen;
    lastTime = 0.;
    while (std::getline(inp, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        auto p = Split(line, ',');
        if (p.size() != 6) throw std::runtime_error("bad mobility row");
        if (!g_ids.count(p[1]) || p[1] == "RSU")
            throw std::runtime_error("unexpected mobility identity");
        double t = std::stod(p[0]);
        double x = std::stod(p[2]), y = std::stod(p[3]);
        if (t < 0 || !std::isfinite(t) || !std::isfinite(x) || !std::isfinite(y))
            throw std::runtime_error("nonfinite mobility event");
        int i = g_ids.at(p[1]);
        if (seen[std::make_pair(t, i)]) throw std::runtime_error("duplicate mobility row");
        seen[std::make_pair(t, i)] = true;
        if (p[5] != "0" && p[5] != "1") throw std::runtime_error("bad active flag");
        if (p[5] == "0") x = 1e7 + i*100.;
        Simulator::Schedule(Seconds(t), &ConstantPositionMobilityModel::SetPosition,
                            g_position.at(i), Vector(x,y,0));
        lastTime = std::max(lastTime, t);
    }
}

// UDP application envelope: magic(4), id(4), segment(2), total(2),
// kind(1), reserved(1), size(2) = 16 bytes. All integers network order.
void Tx(uint32_t id, int sender, int target, uint8_t kind, uint16_t segment,
        uint16_t total, const std::vector<uint8_t>& data) {
    if (data.size() > UINT16_MAX) throw std::runtime_error("oversized datagram");
    std::vector<uint8_t> wire;
    wire.reserve(HEADER_SIZE + data.size());
    AddU32(wire, MAGIC); AddU32(wire, id);
    AddU16(wire, segment); AddU16(wire, total);
    wire.push_back(kind); wire.push_back(0);
    AddU16(wire, static_cast<uint16_t>(data.size()));
    wire.insert(wire.end(), data.begin(), data.end());
    Ipv4Address ip = target < 0 ? Ipv4Address("255.255.255.255") : g_ip.at(target);
    Ptr<Packet> pkt = Create<Packet>(wire.data(), wire.size());
    int sent = g_sockets.at(sender)->SendTo(pkt, 0, InetSocketAddress(ip, PORT));
    if (sent >= 0) {
        g_appTxBytes += wire.size(); g_appTxPackets++;
        g_tx << std::fixed << std::setprecision(6) << Simulator::Now().GetSeconds()
             << ',' << id << ',' << g_names.at(sender) << ','
             << (target < 0 ? "BCAST" : g_names.at(target)) << ','
             << int(kind) << ',' << segment << ',' << wire.size() << '\n';
    }
}

void DataFragment(uint32_t id, int dest, uint16_t segment) {
    const Flow& f = GetFlow(id);
    if (!WithinDeadline(f.round)) return; // cancel remaining late segments
    uint16_t total = SegmentCount(f);
    if (segment >= total) return;
    auto lo = f.payload.begin() + std::size_t(segment)*g_chunkSize;
    auto hi = f.payload.begin() + std::min(f.payload.size(), (std::size_t(segment)+1)*g_chunkSize);
    Tx(f.id, f.source, dest, DATA, segment, total, std::vector<uint8_t>(lo, hi));
}

void OnDelivered(uint32_t id, int receiver);
void StartFlow(uint32_t id) {
    const Flow& f = GetFlow(id);
    if (f.tag=="local_state" || f.tag=="local_vote")
        throw std::runtime_error("local-only signed packet entered radio");
    if (!WithinDeadline(f.round)) {
        Event(f.round,"blocked_after_deadline",g_names[f.source],std::to_string(id));
        return;
    }
    if (!g_started.insert(id).second) return;
    Event(f.round,"begin_tx",g_names[f.source],std::to_string(id));
    uint16_t n = SegmentCount(f);
    for (uint16_t i = 0; i < n; ++i) {
        if (f.broadcast) {
            Simulator::Schedule(MilliSeconds(g_gapMs * i), &DataFragment, id, -1, i);
        } else {
            for (auto dst : f.recipients)
                Simulator::Schedule(MilliSeconds(g_gapMs * i), &DataFragment, id, dst, i);
        }
    }
}

bool IsRecipient(const Flow& f, int idx) {
    return std::find(f.recipients.begin(), f.recipients.end(), idx) != f.recipients.end();
}

Reception& State(uint32_t id, int node) {
    auto key = std::make_pair(id, node);
    auto& s = g_rx[key];
    if (s.got.empty()) {
        const auto n = SegmentCount(GetFlow(id));
        s.got.resize(n, false);
        s.fragments.resize(n);
    }
    return s;
}

void StartFlow(uint32_t id); // called by received-data gates

void MaybeReport(int r) {
    auto& p=g_rounds.at(r);
    if (p.reportStarted || !p.proposalStarted || p.votesSeen.size()<3 ||
        !WithinDeadline(r)) return;
    // The collector's local ballot is mandatory in this honest-case.
    if (!p.votesSeen.count(p.leader)) return;
    uint32_t mask=0;
    uint32_t selected=0;
    for (size_t i=0;i<p.committee.size();++i) {
        int uid=p.committee.at(i);
        if (uid==p.leader && p.votesSeen.count(uid)) {
            mask |= (1u<<i); selected++; break;
        }
    }
    for (size_t i=0;i<p.committee.size() && selected<3;++i) {
        int uid=p.committee.at(i);
        if (uid!=p.leader && p.votesSeen.count(uid)) {
            mask |= (1u<<i); selected++;
        }
    }
    if (selected!=3 || !p.reportForMask.count(mask))
        throw std::runtime_error("received quorum has no presigned exact-subset report");
    p.reportStarted=true;
    uint32_t id=p.reportForMask.at(mask);
    Event(r,"quorum_ready",g_names[p.leader],std::to_string(mask));
    Simulator::Schedule(MilliSeconds(6),&StartFlow,id);
}

void MaybeVote(int r,int voter) {
    auto& p=g_rounds.at(r);
    if (voter==p.leader || p.voteStarted.count(voter) ||
        !p.configsSeen.count(voter) || !p.proposalsSeen.count(voter) ||
        !WithinDeadline(r)) return;
    if (!p.voteFor.count(voter)) return;
    p.voteStarted.insert(voter);
    Event(r,"member_voting",g_names[voter]);
    Simulator::Schedule(MilliSeconds(12+4*(voter%4)),&StartFlow,p.voteFor.at(voter));
}

void MaybeProposal(int r) {
    auto& p=g_rounds.at(r);
    if (p.proposalStarted || !p.localStateSeen || !p.configsSeen.count(p.leader)
        || !WithinCollection(r)) return;
    for (auto member:p.requiredStates) {
        if (!p.statesSeen.count(member)) return;
    }
    p.proposalStarted=true;
    p.votesSeen.insert(p.leader); // local signed vote, no radio TX
    Event(r,"signed_candidate_evidence_collected",g_names[p.leader]);
    // Stage5 collection ends at t0 + 80ms in the strict paper profile.
    // It may be aggregated earlier only in the expressly noncomparable demo.
    double lead = (p.deadlineS-p.startS<1.0) ?
                  std::max(p.collectionEndS, Simulator::Now().GetSeconds()+0.008) :
                  Simulator::Now().GetSeconds()+0.008;
    if (lead <= p.deadlineS+1e-9) {
        Simulator::Schedule(Seconds(std::max(0.,lead-Simulator::Now().GetSeconds())),
                            &StartFlow,p.proposal);
    }
}

void LocalState(uint32_t id) {
    const auto& f=GetFlow(id);
    auto& p=g_rounds.at(f.round);
    if (p.localState!=id || f.source!=p.leader) throw std::runtime_error("invalid local signed state");
    if (!WithinCollection(f.round)) return;
    p.localStateSeen=true;
    p.statesSeen.insert(f.source);
    Event(f.round,"local_signed_state",g_names[f.source]);
    MaybeProposal(f.round);
}

void OnDelivered(uint32_t id, int receiver) {
    const auto& f=GetFlow(id);
    auto& p=g_rounds.at(f.round);
    Event(f.round,"complete_rx",g_names.at(receiver),std::to_string(id));
    if (!WithinDeadline(f.round)) {
        Event(f.round,"late_rx_ignored",g_names.at(receiver),std::to_string(id));
        return;
    }
    if (f.tag=="state" && receiver==p.leader) {
        if (!WithinCollection(f.round)) {
            Event(f.round,"late_state_ignored",g_names.at(receiver),std::to_string(id));
            return;
        }
        p.statesSeen.insert(f.source);
        MaybeProposal(f.round);
    } else if (f.tag=="config") {
        p.configsSeen.insert(receiver);
        MaybeVote(f.round,receiver);
        MaybeProposal(f.round);
    } else if (f.tag=="proposal" && receiver!=p.leader) {
        p.proposalsSeen.insert(receiver);
        MaybeVote(f.round,receiver);
    } else if (f.tag=="vote" && receiver==p.leader) {
        p.votesSeen.insert(f.source);
        MaybeReport(f.round);
    } else if (f.tag=="report" && receiver==p.rsu && !p.ackStarted) {
        p.ackStarted=true;
        Event(f.round,"rsu_report_received",g_names[receiver],std::to_string(id));
        Simulator::Schedule(MilliSeconds(8),&StartFlow,p.ack);
    } else if (f.tag=="ack" && receiver==p.leader) {
        p.ackReceived=true;
        Event(f.round,"round_ack_received",g_names[receiver]);
    }
}

void HandleRx(Ptr<Socket> socket) {
    int receiver = -1;
    for (size_t i = 0; i < g_sockets.size(); ++i)
        if (g_sockets[i] == socket) { receiver = static_cast<int>(i); break; }
    if (receiver < 0) return;
    Address from;
    Ptr<Packet> pkt;
    while ((pkt = socket->RecvFrom(from))) {
        if (pkt->GetSize() < HEADER_SIZE || !InetSocketAddress::IsMatchingType(from)) continue;
        Ipv4Address remote = InetSocketAddress::ConvertFrom(from).GetIpv4();
        int sender = -1;
        for (size_t i = 0; i < g_ip.size(); ++i)
            if (g_ip[i] == remote) { sender = static_cast<int>(i); break; }
        if (sender < 0) continue;
        std::vector<uint8_t> wire(pkt->GetSize());
        pkt->CopyData(wire.data(), wire.size());
        if (ReadU32(wire, 0) != MAGIC) continue;
        uint32_t id = ReadU32(wire, 4);
        if (!g_flowIndices.count(id)) continue;
        const Flow& f = GetFlow(id);
        uint16_t segment = ReadU16(wire, 8);
        uint16_t total = ReadU16(wire, 10);
        uint8_t kind = wire[12];
        uint16_t length = ReadU16(wire, 14);
        if (HEADER_SIZE + size_t(length) != wire.size() || total != SegmentCount(f)) continue;
        std::vector<uint8_t> payload(wire.begin() + HEADER_SIZE, wire.end());
        if (kind == DATA) {
            if (sender != f.source || !IsRecipient(f, receiver) || segment >= total) continue;
            auto& s = State(id, receiver);
            if (!s.got[segment]) {
                g_rxFragments << std::fixed << std::setprecision(6)
                              << Simulator::Now().GetSeconds() << ',' << id << ','
                              << g_names.at(receiver) << ',' << g_names.at(sender) << ','
                              << segment << ',' << total << ',' << wire.size() << '\n';
                s.got[segment] = true;
                s.fragments[segment] = std::move(payload);
            }
            if (!s.complete && std::all_of(s.got.begin(), s.got.end(), [](bool x){return x;})) {
                std::vector<uint8_t> assembled;
                for (auto& part : s.fragments) assembled.insert(assembled.end(), part.begin(), part.end());
                // Byte comparison against the manifest input is a transport
                // integrity check only; independent signatures are checked
                // later in the Python result verifier.
                if (assembled != f.payload) continue;
                s.complete = true;
                std::string file = std::to_string(id) + "_" + g_names.at(receiver) + ".bin";
                std::ofstream bin(g_deliveryDir/file, std::ios::binary);
                bin.write(reinterpret_cast<const char*>(assembled.data()), assembled.size());
                bin.close();
                g_delivered << id << ',' << g_names.at(receiver) << ',' << std::fixed
                            << std::setprecision(6) << Simulator::Now().GetSeconds()
                            << ',' << assembled.size() << ',' << file << '\n';
                OnDelivered(id, receiver);
            }
        }
    }
}

} // namespace

int main(int argc, char** argv) {
    std::string workload, mobility, bundleId, out="stage9_ns3_results";
    std::string runToken;
    uint32_t seed=1, run=1, chunk=900;
    double rsuX=500.,rsuY=2.,power=27.,exponent=2.0,gapMs=2.0;
    uint32_t periodMs=0,collectionWindowMs=0,consensusDeadlineMs=0;
    std::string roundStarts,requiredMasks;
    bool pcap=true;
    CommandLine cmd(__FILE__);
    cmd.AddValue("workload","Stage9 messages.csv (all signed candidates)",workload);
    cmd.AddValue("mobility","Stage8 SUMO converted mobility.csv",mobility);
    cmd.AddValue("bundleId","SHA-256 of signed messages.csv",bundleId);
    cmd.AddValue("runToken","Stage92 per-run 128-bit random provenance marker",runToken);
    cmd.AddValue("out","Native result directory",out);
    cmd.AddValue("seed","Native RNG seed",seed);
    cmd.AddValue("run","Native RNG stream run",run);
    cmd.AddValue("rsuX","RSU east coordinate in meters",rsuX);
    cmd.AddValue("rsuY","RSU lateral coordinate in meters",rsuY);
    cmd.AddValue("roundStarts","Four signed round start times, comma separated",roundStarts);
    cmd.AddValue("requiredMasks","Four 20-bit signed candidate evidence masks",requiredMasks);
    cmd.AddValue("periodMs","Signed round period (milliseconds)",periodMs);
    cmd.AddValue("collectionWindowMs","Signed state collection cutoff (milliseconds)",collectionWindowMs);
    cmd.AddValue("consensusDeadlineMs","Signed consensus deadline (milliseconds)",consensusDeadlineMs);
    cmd.AddValue("txPowerDbm","PHY TX power",power);
    cmd.AddValue("pathLossExponent","LOS demonstration channel exponent",exponent);
    cmd.AddValue("chunkBytes","Application fragment size",chunk);
    cmd.AddValue("chunkGapMs","Inter-fragment gap ms",gapMs);
    cmd.AddValue("pcap","Enable packet capture",pcap);
    cmd.Parse(argc,argv);
    if (workload.empty() || mobility.empty() || bundleId.size()!=64) {
        std::cerr << "Provide --workload --mobility --bundleId=<sha256>\n"; return 2;
    }
    if (chunk<64 || chunk>1200 || exponent<1.5 || exponent>5.0 || gapMs<=0 ||
        !std::isfinite(power) || !std::isfinite(rsuX) || !std::isfinite(rsuY) ||
        periodMs==0 || collectionWindowMs==0 || consensusDeadlineMs==0 ||
        collectionWindowMs>=consensusDeadlineMs || consensusDeadlineMs>=periodMs ||
        Split(roundStarts,',').size()!=4 || Split(requiredMasks,',').size()!=4) {
        std::cerr << "Missing/invalid signed RSU geometry or per-round timing flags\n";
        return 2;
    }
    if (!runToken.empty()) {
        if (runToken.size()!=32 ||
            !std::all_of(runToken.begin(),runToken.end(),[](char c) {
                return (c>='0' && c<='9') || (c>='a' && c<='f'); })) {
            std::cerr << "Invalid runToken: expected 32 lowercase hex characters\n";
            return 2;
        }
    }
    g_chunkSize=chunk; g_gapMs=gapMs;
    RngSeedManager::SetSeed(seed);
    RngSeedManager::SetRun(run);
    try {
        // The exported MACC prototype names its vehicles V001..Vnnn.
        // Infer identities from manifest, never from FCD (other road users may
        // appear in SUMO and must not gain a protocol identity).
        std::ifstream fh(workload);
        std::string line;
        if (!std::getline(fh, line)) throw std::runtime_error("empty workload");
        std::set<std::string> nodeSet = {"RSU"};
        while (std::getline(fh, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            auto fields = Split(line, ',');
            if (fields.size() != 10) continue;
            nodeSet.insert(fields[3]);
            for (auto& dst : Split(fields[4], ';')) nodeSet.insert(dst);
        }
        // A node present in SUMO but not transmitting must still occupy
        // wireless channel as a potential receiver. Include all FCD node IDs.
        std::ifstream mf(mobility);
        if (!std::getline(mf, line)) throw std::runtime_error("empty mobility");
        while (std::getline(mf, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            auto fields = Split(line, ',');
            if (fields.size() == 6) nodeSet.insert(fields[1]);
        }
        g_names.assign(nodeSet.begin(), nodeSet.end());
        for (size_t i = 0; i < g_names.size(); ++i) g_ids[g_names[i]] = i;
        LoadWorkload(workload);
        auto starts=Split(roundStarts,',');
        auto masks=Split(requiredMasks,',');
        for (int r=0;r<4;r++) {
            auto& p=g_rounds.at(r);
            p.startS=std::stod(starts.at(r));
            uint32_t mask=static_cast<uint32_t>(std::stoul(masks.at(r)));
            if (mask==0 || mask>=(1u<<20) || !std::isfinite(p.startS) ||
                p.startS<0) throw std::runtime_error("invalid candidate evidence mask/time");
            p.collectionEndS=p.startS+collectionWindowMs/1000.;
            p.deadlineS=p.startS+consensusDeadlineMs/1000.;
            if (r>0 && std::abs(p.startS - g_rounds.at(r-1).startS -
                                  periodMs/1000.)>1e-6)
                throw std::runtime_error("round starts contradict period");
            for (int i=0;i<20;i++) if (mask & (1u<<i)) {
                std::ostringstream id; id << 'V' << std::setw(3) << std::setfill('0') << i+1;
                p.requiredStates.insert(g_ids.at(id.str()));
            }
            if (!p.requiredStates.count(p.leader))
                throw std::runtime_error("collector missing from required evidence");
            for (const auto& f:g_flows) if (f.round==r && f.sendS>=0) {
                if (f.sendS+1e-8<p.startS || f.sendS>p.deadlineS+1e-8)
                    throw std::runtime_error("fixed signed TX outside round deadline");
                if ((f.tag=="state" || f.tag=="local_state") &&
                    p.requiredStates.count(f.source) &&
                    f.sendS>p.collectionEndS+1e-8)
                    throw std::runtime_error("candidate signed state after collection cutoff");
            }
        }
        fs::create_directories(out);
        g_deliveryDir = fs::path(out)/"deliveries";
        fs::create_directories(g_deliveryDir);
        g_tx.open(fs::path(out)/"tx.csv");
        g_events.open(fs::path(out)/"protocol_events.csv");
        g_delivered.open(fs::path(out)/"delivered.csv");
        g_rxFragments.open(fs::path(out)/"rx_fragments.csv");
        if (!g_tx || !g_delivered || !g_events || !g_rxFragments)
            throw std::runtime_error("cannot open outputs");
        g_tx << "time_s,flow_id,source,target,kind,fragment,app_wire_bytes\n";
        g_events << "time_s,round,event,node,detail\n";
        g_delivered << "flow_id,receiver,complete_s,app_bytes,file\n";
        g_rxFragments << "time_s,flow_id,receiver,source,fragment,total,app_wire_bytes\n";

        g_nodes.Create(g_names.size());
        double maxMobTime = 0.;
        LoadMobility(mobility, maxMobTime);
        // Place RSU at a fixed roadside coordinate.
        int rsu = g_ids.at("RSU");
        g_position[rsu]->SetPosition(Vector(rsuX,rsuY,0));

        YansWifiChannelHelper channel;
        channel.SetPropagationDelay("ns3::ConstantSpeedPropagationDelayModel");
        channel.AddPropagationLoss("ns3::LogDistancePropagationLossModel",
                                   "Exponent", DoubleValue(exponent));
        YansWifiPhyHelper phy;
        phy.SetChannel(channel.Create());
        phy.Set("TxPowerStart", DoubleValue(power));
        phy.Set("TxPowerEnd", DoubleValue(power));
        Wifi80211pHelper wifi = Wifi80211pHelper::Default();
        wifi.SetRemoteStationManager("ns3::ConstantRateWifiManager",
                                     "DataMode", StringValue("OfdmRate6MbpsBW10MHz"),
                                     "ControlMode", StringValue("OfdmRate6MbpsBW10MHz"));
        NqosWaveMacHelper mac = NqosWaveMacHelper::Default();
        NetDeviceContainer devices = wifi.Install(phy, mac, g_nodes);
        InternetStackHelper internet;
        internet.Install(g_nodes);
        Ipv4AddressHelper ip;
        ip.SetBase("10.1.0.0", "255.255.0.0");
        Ipv4InterfaceContainer iface = ip.Assign(devices);
        for (size_t i = 0; i < g_names.size(); ++i) {
            g_ip.push_back(iface.GetAddress(i));
            Ptr<Socket> s = Socket::CreateSocket(g_nodes.Get(i), UdpSocketFactory::GetTypeId());
            s->SetAllowBroadcast(true);
            if (s->Bind(InetSocketAddress(Ipv4Address::GetAny(), PORT)) < 0)
                throw std::runtime_error("UDP port binding failed");
            s->SetRecvCallback(MakeCallback(&HandleRx));
            g_sockets.push_back(s);
        }
        if (pcap) phy.EnablePcapAll((fs::path(out)/"macc-80211p").string(), true);

        double finalTime=0.;
        for (const auto& f:g_flows) {
            if (f.tag=="config" || f.tag=="state" || f.tag=="local_state") {
                if (f.sendS<0) throw std::runtime_error("fixed stage without launch time");
                if (f.tag=="local_state") Simulator::Schedule(Seconds(f.sendS),&LocalState,f.id);
                else Simulator::Schedule(Seconds(f.sendS),&StartFlow,f.id);
                finalTime=std::max(finalTime,f.sendS);
            } else if (f.sendS>=0) {
                throw std::runtime_error("causal stage cannot have prescheduled time");
            }
        }
        // Preserve a small after-deadline observation window for late frames,
        // but every round strictly stops making protocol progress at deadline.
        Simulator::Stop(Seconds(g_rounds.at(3).deadlineS+0.2));
        Simulator::Run();
        Simulator::Destroy();
        g_tx.flush(); g_delivered.flush(); g_events.flush(); g_rxFragments.flush();
        std::ofstream summary(fs::path(out)/"native_run.json");
        summary << "{\n  \"simulator\": \"ns-3\",\n"
                << "  \"wireless\": \"ns3_WiFi_80211p_OCB_10MHz\",\n"
                << "  \"mode\": \"rx_gated_closed_loop\",\n"
                << "  \"bundle_id\": \"" << bundleId << "\",\n"
                << "  \"run_token\": \"" << runToken << "\",\n"
                << "  \"pcap_enabled\": " << (pcap ? "true" : "false") << ",\n"
                << "  \"tx_power_dbm\": " << power << ",\n"
                << "  \"path_loss_exponent\": " << exponent << ",\n"
                << "  \"chunk_bytes\": " << chunk << ",\n"
                << "  \"chunk_gap_ms\": " << gapMs << ",\n"
                << "  \"node_count\": " << g_names.size() << ",\n"
                << "  \"seed\": " << seed << ",\n  \"rng_run\": " << run << ",\n"
                << "  \"rsu_x_cm\": " << std::llround(rsuX*100) << ",\n"
                << "  \"rsu_y_cm\": " << std::llround(rsuY*100) << ",\n"
                << "  \"round_period_ms\": " << periodMs << ",\n"
                << "  \"collection_window_ms\": " << collectionWindowMs << ",\n"
                << "  \"consensus_deadline_ms\": " << consensusDeadlineMs << ",\n"
                << "  \"round_starts_s\": [";
        for (int r=0;r<4;r++) {
            if (r) summary << ',';
            summary << std::fixed << std::setprecision(6) << g_rounds.at(r).startS;
        }
        summary << "],\n"
                << "  \"app_tx_packets\": " << g_appTxPackets << ",\n"
                << "  \"app_tx_bytes\": " << g_appTxBytes << ",\n"
                << "  \"rx_gated\": true,\n"
                << "  \"signatures_verified_independently_by_python\": true,\n"
                << "  \"per_round_ack_received_native\": [";
        for (int r=0;r<4;r++) {
            if (r) summary << ',';
            summary << (g_rounds[r].ackReceived ? "true" : "false");
        }
        summary << "]\n}\n";
        std::cout << "Finished native RX-gated 802.11p quorum case: " << out << "\n";
        return 0;
    } catch (const std::exception& err) {
        std::cerr << "Stage9 ns-3 error: " << err.what() << '\n';
        Simulator::Destroy();
        return 1;
    }
}
