#include "../src/macc_platoon/stage98/online_core98.hpp"
#include <cassert>
#include <iostream>
#include <fstream>
#include <sstream>
using namespace macc98;
int main(int argc,char**argv){
    if(argc!=2)return 3;
    std::ifstream file(argv[1]);std::string line;std::getline(file,line);
    Crypto crypto;int count=0;
    while(std::getline(file,line)){
        std::stringstream ss(line);std::string who,sk,pk;
        std::getline(ss,who,',');std::getline(ss,sk,',');std::getline(ss,pk,',');
        crypto.add(node_id(who),unhex(sk),unhex(pk));++count;
    }
    assert(count==21);
    Message m;m.kind=LINK_PROBE;m.round=0;m.epoch=1;m.from=6;m.to=0;
    m.body=packstr({"BEACON98","sample-config-hash","0"});
    auto signedPacket=encode(m,crypto);
    assert(signedPacket.size()>79 && signedPacket[0]=='M' && signedPacket[2]=='8' && signedPacket[4]==3);
    auto parsed=decode(signedPacket,crypto);
    assert(parsed.kind==LINK_PROBE && parsed.from==6 && parsed.to==0);
    auto tampered=signedPacket;tampered[19]^=1;
    bool blocked=false;
    try{decode(tampered,crypto);}catch(const std::exception&){blocked=true;}
    assert(blocked);
    std::cout<<"STAGE98_NATIVE_CRYPTO_PROBE_TAMPER_REJECTED\n";
}
