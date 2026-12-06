/* Genuine zlib6 and OpenSSL Ed25519 single-node authentication tests.
 * This binary does NOT use ns-3 and claims no wireless measurement.
 */
#include "../src/macc_platoon/stage96/online_core96.hpp"
#include "../src/macc_platoon/stage96/transport96.hpp"
#include <iostream>
#include <fstream>
namespace M=macc93;
int main(int argc,char**argv){
 try{
   macc96::insist(argc==2,"need Stage95 test keys CSV");
   M::Crypto identity;std::ifstream in(argv[1]);std::string row;std::getline(in,row);
   while(std::getline(in,row))if(!row.empty()){
     auto cols=M::split(row,',');identity.add(M::node_id(cols[0]),M::unhex(cols[1]),M::unhex(cols[2]));
   }
   M::Bytes witness;
   for(int k=0;k<20;k++){
     std::string payload="V001:round0:signed-state-20:"+std::to_string(k)+std::string(80,'A');
     witness.insert(witness.end(),payload.begin(),payload.end());
   }
   macc96::Zlib z;
   auto compressed=z.deflate(witness);
   macc96::insist(compressed.size()<witness.size(),"zlib failed to compress repeated evidence");
   macc96::insist(z.inflate(compressed,witness.size())==witness,"roundtrip not exact");
   auto tampered=compressed;tampered[tampered.size()/2]^=0xff;
   bool rejected=false;
   try{auto x=z.inflate(tampered,witness.size());rejected=(x!=witness);}
   catch(const std::exception&){rejected=true;}
   macc96::insist(rejected,"malformed compressed proposal accepted");
   auto missing=macc96::missing({true,false,true,false},4);
   macc96::insist((missing==std::vector<unsigned>{1,3}),"selective missing not exact");
   macc96::insist(macc96::parse(macc96::list(missing),4)==missing,"NACK roundtrip failed");
   for(auto bad:{std::string("0;0"),std::string("5"),std::string("3;"),std::string("-1")}){
     bool failed=false;try{(void)macc96::parse(bad,4);}catch(const std::exception&){failed=true;}
     macc96::insist(failed,"unsafe NACK range/replay accepted");
   }
   M::Message nack;nack.kind=M::NACK;nack.from=1;nack.to=2;nack.round=0;nack.epoch=1;
   nack.body=M::packstr({"NACK96","config-digest","1","13","0;2"});
   auto signedNack=M::encode(nack,identity);
   auto check=M::decode(signedNack,identity);
   macc96::insist(check.kind==7 && check.from==1,"not signed NACK");
   signedNack.back()^=1;bool sigReject=false;
   try{(void)M::decode(signedNack,identity);}catch(const std::exception&){sigReject=true;}
   macc96::insist(sigReject,"forged NACK signature accepted");
   std::cout<<"STAGE96_ZLIB_ED25519_AND_SELECTIVE_NACK_PASS\n";return 0;
 }catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 2;}
}
