/* Standalone Ed25519 + f=1 quorum safety test; NO ns-3 wireless claims. */
#include "../src/macc_platoon/stage95/online_core95.hpp"
#include <fstream>
#include <iostream>
namespace M=macc93;
int main(int argc,char**argv){
 try{
    M::need(argc==4,"require keys.csv rounds.csv states.csv");M::Crypto c;
    std::ifstream f(argv[1]);std::string line;std::getline(f,line);
    while(std::getline(f,line))if(!line.empty()){
       auto p=M::split(line,',');c.add(M::node_id(p[0]),M::unhex(p[1]),M::unhex(p[2]));
    }
    std::ifstream rs(argv[2]);std::getline(rs,line);std::getline(rs,line);
    auto row=M::split(line,',');M::need(row.size()==11,"bad round CSV");
    M::Policy p;p.round=0;p.epoch=uint16_t(std::stoi(row[2]));p.leader=M::node_id(row[3]);
    p.configHash=row[6];p.minEvidence=13;
    for(auto& n:M::split(row[5],';'))p.committee.push_back(M::node_id(n));
    auto n=p.committee.size();const auto quorum=(n+1)/2+1;
    M::need((n==4||n==7)&&unsigned(std::stoul(row[8]))==quorum,"wrong quorum");
    std::ifstream st(argv[3]);std::getline(st,line);
    std::map<uint8_t,M::ExpectedState> expected;
    while(std::getline(st,line))if(!line.empty()){
       auto s=M::split(line,',');if(s[0]!="0")continue;
       expected[M::node_id(s[1])]={std::stoi(s[3]),std::stoi(s[4]),std::stoi(s[5]),std::stoi(s[2])};
    }
    std::vector<M::Bytes> states;
    for(uint8_t uid=1;uid<=13;uid++){
       auto x=expected.at(uid);M::Message m;m.kind=M::STATE;m.round=0;
       m.epoch=p.epoch;m.from=uid;m.to=p.leader;
       m.body=M::packstr({p.configHash,std::to_string(x.x),std::to_string(x.y),
                    std::to_string(x.speed),std::to_string(x.observedMs)});
       states.push_back(M::encode(m,c));
    }
    auto e=M::evidence_of(c,p,expected,states);
    M::Message report;report.kind=M::REPORT;report.round=0;
    report.epoch=p.epoch;report.from=p.leader;report.to=21;
    auto check=[&](const std::vector<M::Bytes>& votes)->bool{
       report.body=M::pack(M::report_parts(p,e,votes));
       try{M::validate_report(c,M::decode(M::encode(report,c),c),p,expected);return true;}
       catch(const std::exception&){return false;}
    };
    std::vector<M::Bytes> votes;
    for(auto uid:p.committee){M::Message v;v.kind=M::VOTE;v.round=0;
        v.epoch=p.epoch;v.from=uid;v.to=p.leader;
        v.body=M::pack(M::vote_parts(p,e));votes.push_back(M::encode(v,c));}
    M::need(!check(std::vector<M::Bytes>(votes.begin(),votes.begin()+quorum-1)),
        "accepted below-safe quorum");
    M::need(check(std::vector<M::Bytes>(votes.begin(),votes.begin()+quorum)),
        "valid safe quorum rejected");
    auto duplicate=std::vector<M::Bytes>(votes.begin(),votes.begin()+quorum);
    duplicate.back()=duplicate.front();M::need(!check(duplicate),"duplicate signer accepted");
    M::need(!check({}),"empty QC accepted");
    std::cout<<"STAGE95_REAL_ED25519_QUORUM_"<<n<<"_PASS\n";
    return 0;
 }catch(const std::exception& x){std::cerr<<x.what()<<'\n';return 2;}
}
