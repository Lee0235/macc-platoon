/* This is a NON-ns3 C++17 cryptographic protocol test harness.
 * It exercises the EXACT Stage93 online shared native core. It does not
 * claim or fabricate any wireless TX/RX results.
 */
#include "../src/macc_platoon/stage97/online_core97.hpp"
#include <fstream>
#include <iostream>
namespace M=macc97;
int main(int argc,char** argv){
    try{
        if(argc!=3)return 11;
        M::Crypto c;
        std::ifstream keys(argv[1]), states(argv[2]);
        M::need(bool(keys)&&bool(states),"missing test input");
        std::string line;std::getline(keys,line);
        while(std::getline(keys,line))if(!line.empty()){
            auto p=M::split(line,',');M::need(p.size()==3,"keys CSV");
            c.add(M::node_id(p[0]),M::unhex(p[1]),M::unhex(p[2]));
        }
        M::Policy policy;policy.round=0;policy.epoch=1;policy.leader=6;
        policy.committee={6,7,8,9};policy.minEvidence=13;
        policy.configHash="stage97-test-bind";policy.roundStartMs=25800;policy.view=1;
        std::map<uint8_t,M::ExpectedState> expected;
        std::getline(states,line);
        while(std::getline(states,line))if(!line.empty()){
            auto p=M::split(line,',');M::need(p.size()==7,"states CSV");
            if(p[0]!="0")continue;
            expected[M::node_id(p[1])]={std::stoi(p[3]),std::stoi(p[4]),std::stoi(p[5]),std::stoi(p[2])};
        }
        M::need(expected.size()==20,"not 20 states");
        std::vector<M::Bytes> stateBytes;
        for(uint8_t uid=1;uid<=13;uid++){
            auto state=expected.at(uid);M::Message m;
            m.kind=M::STATE;m.round=policy.round;m.epoch=policy.epoch;m.from=uid;m.to=policy.leader;
            m.body=M::packstr({policy.configHash,std::to_string(state.x),std::to_string(state.y),
                                std::to_string(state.speed),std::to_string(state.observedMs)});
            stateBytes.push_back(M::encode(m,c));
        }
        auto fakeTruth=expected;
        for(auto& [u,v]:fakeTruth){v.speed=99999;v.x=99999;}
        auto evidence=M::evidence_of(c,policy,fakeTruth,stateBytes);
        M::need(evidence.mean!=99999,"online evidence oracle used unexpected ground truth");
        M::Message prop;prop.kind=M::PROPOSAL;prop.round=0;prop.epoch=1;prop.from=6;prop.to=0;
        prop.body=M::pack(M::proposal_parts(policy,evidence));
        auto actual=M::decode(M::encode(prop,c),c);
        auto rebuilt=M::validate_proposal(c,actual,policy,expected);
        M::need(rebuilt.reportDigest==evidence.reportDigest,"proposal digest changed");
        std::vector<M::Bytes> signedVotes;
        for(uint8_t uid:std::vector<uint8_t>{6,7,8}){
            M::Message vote;vote.kind=M::VOTE;vote.round=0;vote.epoch=1;
            vote.from=uid;vote.to=6;vote.body=M::pack(M::vote_parts(policy,evidence));
            auto bytes=M::encode(vote,c);M::check_vote(M::decode(bytes,c),policy,evidence);
            signedVotes.push_back(bytes);
        }
        M::Message report;report.kind=M::REPORT;report.round=0;report.epoch=1;report.from=6;report.to=21;
        report.body=M::pack(M::report_parts(policy,evidence,signedVotes));
        auto ok=M::validate_report(c,M::decode(M::encode(report,c),c),policy,expected);
        M::need(ok.reportDigest==evidence.reportDigest,"report digest changed");
        // A modified signed message must never verify.
        auto tampered=stateBytes.front();tampered[18]^=1;
        bool rejected=false;try{M::decode(tampered,c);}catch(const std::exception&){rejected=true;}
        M::need(rejected,"tampered vehicle signature accepted");
        rejected=false;try{M::evidence_of(c,policy,expected,std::vector<M::Bytes>(stateBytes.begin(),stateBytes.begin()+12));}
        catch(const std::exception&){rejected=true;}
        M::need(rejected,"12-of-20 evidence accepted");
        rejected=false;try{M::validate_report(c,M::decode(M::encode(report,c),c),policy,expected);}
        catch(const std::exception&){rejected=true;}
        M::need(!rejected,"correct report rejected");
        report.body=M::pack(M::report_parts(policy,evidence,{signedVotes[0],signedVotes[1]}));
        rejected=false;try{M::validate_report(c,M::decode(M::encode(report,c),c),policy,expected);}
        catch(const std::exception&){rejected=true;}
        M::need(rejected,"2-of-4 QC wrongly accepted");
        report.body=M::pack(M::report_parts(policy,evidence,{signedVotes[0],signedVotes[0],signedVotes[1]}));
        rejected=false;try{M::validate_report(c,M::decode(M::encode(report,c),c),policy,expected);}
        catch(const std::exception&){rejected=true;}
        M::need(rejected,"duplicate QC signer wrongly accepted");
        std::cout<<"STAGE97_SOURCE_PAYLOAD_AUTHENTICATED_EVIDENCE_QC_PASS\n";
        return 0;
    }catch(const std::exception& ex){std::cerr<<ex.what()<<'\n';return 3;}
}
