#pragma once
/* Stage95 online authenticating wire format and deterministic test identities.
 * Standalone C++17; ns-3 scratch links OpenSSL at runtime with dlopen, avoiding
 * unsupported implicit -lcrypto flags in the ns-3.38 scratch build.
 * Requires OpenSSL development headers and libcrypto.so.3 at run time.
 * This is test-only Ed25519 infrastructure, NOT production vehicle PKI.
 */
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <dlfcn.h>
#include <array>
#include <cstdio>
#include <algorithm>
#include <cstdint>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace macc98 {
using Bytes=std::vector<uint8_t>;
inline void fail(const std::string& s) { throw std::runtime_error("Stage93: "+s); }
inline void need(bool c, const std::string& s) { if(!c) fail(s); }
inline void u16(Bytes& b,uint16_t x){b.push_back(x>>8);b.push_back(x&255);}
inline void u32(Bytes& b,uint32_t x){for(int i=3;i>=0;--i)b.push_back((x>>(8*i))&255);}
inline uint16_t get16(const Bytes& b,size_t& p) {need(p+2<=b.size(),"truncated u16");uint16_t x=(uint16_t(b[p])<<8)|b[p+1];p+=2;return x;}
inline uint32_t get32(const Bytes& b,size_t& p) {need(p+4<=b.size(),"truncated u32");uint32_t x=0;for(int i=0;i<4;i++)x=(x<<8)|b[p++];return x;}
inline Bytes raw(const std::string& s){return Bytes(s.begin(),s.end());}
inline std::string str(const Bytes& b){return std::string(b.begin(),b.end());}
inline std::string hex(const Bytes& b){constexpr char H[]="0123456789abcdef";std::string s;for(auto x:b){s+=H[x>>4];s+=H[x&15];}return s;}
inline Bytes unhex(const std::string& s){need(s.size()%2==0,"odd hex");Bytes b;auto val=[](char c)->int{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;return -1;};for(size_t i=0;i<s.size();i+=2){int a=val(s[i]),c=val(s[i+1]);need(a>=0&&c>=0,"invalid lowercase hex");b.push_back((a<<4)|c);}return b;}
inline Bytes pack(const std::vector<Bytes>& fields){need(fields.size()<=64,"too many fields");Bytes b;u16(b,fields.size());for(auto& f:fields){need(f.size()<=1000000,"field too large");u32(b,uint32_t(f.size()));b.insert(b.end(),f.begin(),f.end());}return b;}
inline Bytes packstr(const std::vector<std::string>& fields){std::vector<Bytes> v;for(auto& s:fields)v.push_back(raw(s));return pack(v);}
inline std::vector<Bytes> unpack(const Bytes& b){size_t pos=0;const auto n=get16(b,pos);need(n<=64,"too many fields");std::vector<Bytes> out;for(unsigned i=0;i<n;i++){auto len=get32(b,pos);need(len<=1000000&&pos+len<=b.size(),"truncated field");out.emplace_back(b.begin()+pos,b.begin()+pos+len);pos+=len;}need(pos==b.size(),"trailing packed data");return out;}
inline std::vector<std::string> unstr(const Bytes& b){std::vector<std::string> s;for(auto& x:unpack(b))s.push_back(str(x));return s;}
inline std::vector<std::string> split(const std::string& s,char ch){std::vector<std::string> out;std::stringstream ss(s);std::string x;while(std::getline(ss,x,ch))out.push_back(x);return out;}
inline std::string node(uint8_t n){if(n==21)return "RSU";need(n>=1&&n<=20,"bad node ID");char x[5];snprintf(x,sizeof(x),"V%03u",unsigned(n));return x;}
inline uint8_t node_id(const std::string& s){if(s=="RSU")return 21;need(s.size()==4&&s[0]=='V',"bad node name");for(int i=1;i<4;i++)need(s[i]>='0'&&s[i]<='9',"bad node number");int n=std::stoi(s.substr(1));need(n>=1&&n<=20,"bad vehicle number");return uint8_t(n);}

class Crypto {
    void* handle=nullptr;
    template<class T> T symbol(const char* n) {auto p=dlsym(handle,n);need(p!=nullptr,std::string("libcrypto symbol missing: ")+n);return reinterpret_cast<T>(p);}
    using NewPriv=EVP_PKEY*(*)(int,ENGINE*,const unsigned char*,size_t);
    using NewPub=EVP_PKEY*(*)(int,ENGINE*,const unsigned char*,size_t);
    using PubRaw=int(*)(const EVP_PKEY*,unsigned char*,size_t*);
    using FreeKey=void(*)(EVP_PKEY*);
    using NewCtx=EVP_MD_CTX*(*)();
    using FreeCtx=void(*)(EVP_MD_CTX*);
    using InitSign=int(*)(EVP_MD_CTX*,EVP_PKEY_CTX**,const EVP_MD*,ENGINE*,EVP_PKEY*);
    using InitVerify=int(*)(EVP_MD_CTX*,EVP_PKEY_CTX**,const EVP_MD*,ENGINE*,EVP_PKEY*);
    using Sign=int(*)(EVP_MD_CTX*,unsigned char*,size_t*,const unsigned char*,size_t);
    using Verify=int(*)(EVP_MD_CTX*,const unsigned char*,size_t,const unsigned char*,size_t);
    using Sha=unsigned char*(*)(const unsigned char*,size_t,unsigned char*);
    NewPriv newPriv;NewPub newPub;PubRaw pubRaw;FreeKey freeKey;
    NewCtx newCtx;FreeCtx freeCtx;InitSign initSign;InitVerify initVerify;Sign digestSign;Verify digestVerify;Sha sha256;
public:
    std::map<uint8_t,Bytes> privateKeys,publicKeys;
    Crypto(){handle=dlopen("libcrypto.so.3",RTLD_NOW|RTLD_LOCAL);if(!handle)handle=dlopen("libcrypto.so",RTLD_NOW|RTLD_LOCAL);need(handle!=nullptr,"libcrypto.so.3 unavailable: install libssl-dev/libssl3");
        newPriv=symbol<NewPriv>("EVP_PKEY_new_raw_private_key");newPub=symbol<NewPub>("EVP_PKEY_new_raw_public_key");pubRaw=symbol<PubRaw>("EVP_PKEY_get_raw_public_key");freeKey=symbol<FreeKey>("EVP_PKEY_free");newCtx=symbol<NewCtx>("EVP_MD_CTX_new");freeCtx=symbol<FreeCtx>("EVP_MD_CTX_free");initSign=symbol<InitSign>("EVP_DigestSignInit");initVerify=symbol<InitVerify>("EVP_DigestVerifyInit");digestSign=symbol<Sign>("EVP_DigestSign");digestVerify=symbol<Verify>("EVP_DigestVerify");sha256=symbol<Sha>("SHA256");}
    Crypto(const Crypto&)=delete;Crypto& operator=(const Crypto&)=delete;
    ~Crypto(){if(handle)dlclose(handle);}
    Bytes hash(const Bytes& b)const{Bytes out(32);need(sha256(b.data(),b.size(),out.data())!=nullptr,"SHA256 failed");return out;}
    std::string hashhex(const Bytes& b)const{return hex(hash(b));}
    void add(uint8_t uid,const Bytes& secret,const Bytes& pub){need(uid>=1&&uid<=21&&secret.size()==32&&pub.size()==32,"bad Ed25519 identity");
        EVP_PKEY* k=newPriv(EVP_PKEY_ED25519,nullptr,secret.data(),32);need(k!=nullptr,"invalid private identity");Bytes derived(32);size_t length=32;int ok=pubRaw(k,derived.data(),&length);freeKey(k);need(ok==1&&length==32&&derived==pub,"public/private identity mismatch");privateKeys[uid]=secret;publicKeys[uid]=pub;}
    Bytes sign(uint8_t uid,const Bytes& msg) const {auto it=privateKeys.find(uid);need(it!=privateKeys.end(),"private key not found");EVP_PKEY* key=newPriv(EVP_PKEY_ED25519,nullptr,it->second.data(),32);need(key,"EVP private key failure");EVP_MD_CTX* ctx=newCtx();need(ctx,"EVP signing ctx failure");need(initSign(ctx,nullptr,nullptr,nullptr,key)==1,"sign init failed");Bytes sig(64);size_t len=64;int ok=digestSign(ctx,sig.data(),&len,msg.data(),msg.size());freeCtx(ctx);freeKey(key);need(ok==1&&len==64,"Ed25519 signing failure");return sig;}
    bool verify(uint8_t uid,const Bytes& msg,const Bytes& sig) const {auto it=publicKeys.find(uid);if(it==publicKeys.end()||sig.size()!=64)return false;EVP_PKEY* key=newPub(EVP_PKEY_ED25519,nullptr,it->second.data(),32);if(!key)return false;EVP_MD_CTX* ctx=newCtx();if(!ctx){freeKey(key);return false;}bool valid=(initVerify(ctx,nullptr,nullptr,nullptr,key)==1&&digestVerify(ctx,sig.data(),sig.size(),msg.data(),msg.size())==1);freeCtx(ctx);freeKey(key);return valid;}
};

enum Kind:uint8_t {CONFIG=1,STATE=2,PROPOSAL=3,VOTE=4,REPORT=5,ACK=6,NACK=7,
                    CONFIG_ACK=8,ACTIVATE=9,LINK_FEEDBACK=10,LINK_PROBE=11};
struct Message {uint8_t kind=0,round=0,from=0,to=0;uint16_t epoch=0;Bytes body,signature;};
inline Bytes unsigned_bytes(const Message& m){need(m.kind>=1&&m.kind<=11&&m.round<4&&m.epoch>0&&m.from>=1&&m.from<=21&&m.to<=21&&m.body.size()<1000000,"invalid signed message header");Bytes b={'M','9','8','C',3,m.kind,m.round};u16(b,m.epoch);b.push_back(m.from);b.push_back(m.to);u32(b,uint32_t(m.body.size()));b.insert(b.end(),m.body.begin(),m.body.end());return b;}
inline Bytes encode(Message m,const Crypto& crypto){Bytes b=unsigned_bytes(m);auto sig=crypto.sign(m.from,b);b.insert(b.end(),sig.begin(),sig.end());return b;}
inline Message decode(const Bytes& b,const Crypto& crypto){need(b.size()>=15+64,"truncated signed message");need(b[0]=='M'&&b[1]=='9'&&b[2]=='8'&&b[3]=='C'&&b[4]==3,"bad signed message domain");Message m;m.kind=b[5];m.round=b[6];size_t pos=7;m.epoch=get16(b,pos);m.from=b[pos++];m.to=b[pos++];uint32_t n=get32(b,pos);need(n<=1000000&&pos+n+64==b.size(),"signed message length mismatch");m.body=Bytes(b.begin()+pos,b.begin()+pos+n);m.signature=Bytes(b.end()-64,b.end());Bytes plain(b.begin(),b.end()-64);need(crypto.verify(m.from,plain,m.signature),"Ed25519 signature invalid");unsigned_bytes(m);return m;}
inline Bytes freeze(const std::vector<Bytes>& signedStates){need(signedStates.size()<=20,"too many states");return pack(signedStates);}
inline std::string report_digest(const Crypto& c,const std::string& conf,const std::string& root,uint32_t bitmap,int mean,unsigned round,unsigned epoch){return c.hashhex(packstr({conf,root,std::to_string(bitmap),std::to_string(mean),std::to_string(round),std::to_string(epoch)}));}
struct Policy {uint8_t round=0;uint16_t epoch=0,view=1;uint8_t leader=0;std::vector<uint8_t> committee;std::string configHash;size_t minEvidence=13;int64_t roundStartMs=0;};
struct ExpectedState {int x=0,y=0,speed=0,observedMs=0;};
struct Evidence {Bytes packed;std::string root,reportDigest;uint32_t bitmap=0;int mean=0;std::vector<uint8_t> members;};
// Online protocol accepts only authenticated vehicle claims. SUMO ground truth is
// intentionally NOT consulted here; physical accuracy is an offline metric.
inline void check_state(const Message& m,const Policy& p,const std::map<uint8_t,ExpectedState>& trace){
    (void)trace;
    need(m.kind==STATE&&m.round==p.round&&m.epoch==p.epoch&&m.to==p.leader&&m.from>=1&&m.from<=20,
         "state identity/epoch mismatch");
    auto fields=unstr(m.body);
    need(fields.size()==5&&fields[0]==p.configHash,"state config binding invalid");
    auto canonical=[](const std::string& v,int64_t lo,int64_t hi)->int64_t {
        need(!v.empty()&&v.size()<=20,"invalid state numeric field");
        size_t pos=0;int64_t n=0;
        try{n=std::stoll(v,&pos,10);}catch(...){fail("invalid state numeric field");}
        need(pos==v.size()&&std::to_string(n)==v&&n>=lo&&n<=hi,"non-canonical/out-of-range state");
        return n;
    };
    canonical(fields[1],-100000000,100000000); // x centimeter
    canonical(fields[2],-100000000,100000000); // y centimeter
    canonical(fields[3],0,100000); // speed centimeter per second
    const int64_t observed=canonical(fields[4],0,100000000);
    need(p.roundStartMs>=observed&&p.roundStartMs-observed<=500,
         "state measurement too stale or from future");
}
inline Evidence evidence_of(const Crypto& c,const Policy& p,const std::map<uint8_t,ExpectedState>& trace,const std::vector<Bytes>& input){
    std::map<uint8_t,Bytes> states;int64_t sum=0;
    for(const auto& bytes:input){
        auto m=decode(bytes,c);check_state(m,p,trace);
        need(!states.count(m.from),"duplicate vehicle evidence");states[m.from]=bytes;
    }
    need(states.size()>=p.minEvidence&&states.size()<=20,"evidence coverage insufficient");
    Evidence e;std::vector<Bytes> canon;
    for(auto& [uid,b]:states){
        e.bitmap|=(uint32_t(1)<<(uid-1));e.members.push_back(uid);canon.push_back(b);
        auto m=decode(b,c);sum+=std::stoll(unstr(m.body).at(3));
    }
    e.mean=int((sum+int64_t(states.size()/2))/int64_t(states.size()));
    e.packed=freeze(canon);e.root=c.hashhex(e.packed);
    e.reportDigest=report_digest(c,p.configHash,e.root,e.bitmap,e.mean,p.round,p.epoch);
    return e;
}
inline std::vector<Bytes> proposal_parts(const Policy& p,const Evidence& e){return {raw(p.configHash),raw(e.root),raw(std::to_string(e.bitmap)),raw(std::to_string(e.mean)),raw(e.reportDigest),e.packed};}
inline Evidence validate_proposal(const Crypto& c,const Message& m,const Policy& p,const std::map<uint8_t,ExpectedState>& expected){need(m.kind==PROPOSAL&&m.round==p.round&&m.epoch==p.epoch&&m.from==p.leader&&m.to==0,"proposal identity invalid");auto fields=unpack(m.body);need(fields.size()==6,"proposal fields invalid");Evidence e=evidence_of(c,p,expected,unpack(fields[5]));need(fields==proposal_parts(p,e),"proposal evidence digest/coverage mismatch");return e;}
inline std::vector<Bytes> vote_parts(const Policy& p,const Evidence& e){return {raw(p.configHash),raw(e.reportDigest),raw(e.root)};}
inline void check_vote(const Message& vote,const Policy& p,const Evidence& e){need(vote.kind==VOTE&&vote.round==p.round&&vote.epoch==p.epoch&&vote.to==p.leader,"vote identity invalid");need(std::find(p.committee.begin(),p.committee.end(),vote.from)!=p.committee.end(),"vote outside committee");need(unpack(vote.body)==vote_parts(p,e),"vote not bound to frozen evidence");}
inline std::vector<Bytes> report_parts(const Policy& p,const Evidence& e,const std::vector<Bytes>& votes){return {raw(p.configHash),raw(e.reportDigest),raw(e.root),raw(std::to_string(e.bitmap)),raw(std::to_string(e.mean)),e.packed,pack(votes)};}
inline Evidence validate_report(const Crypto& c,const Message& m,const Policy& p,const std::map<uint8_t,ExpectedState>& expected){
    need(m.kind==REPORT&&m.round==p.round&&m.epoch==p.epoch&&m.from==p.leader&&m.to==21,"report identity invalid");auto fields=unpack(m.body);need(fields.size()==7,"bad report fields");Evidence e=evidence_of(c,p,expected,unpack(fields[5]));auto votes=unpack(fields[6]);std::set<uint8_t> signers;for(auto& v:votes){auto sv=decode(v,c);check_vote(sv,p,e);need(signers.insert(sv.from).second,"duplicate QC signer");}
    const size_t n=p.committee.size();need(n==4||n==7,"unsupported committee size");
    const size_t quorum=(n+1)/2+1;need(2*quorum>n+1 && quorum<=n-1,"unsafe f=1 quorum");
    need(signers.size()>=quorum,"QC below safe f=1 quorum");need(fields==report_parts(p,e,votes),"report evidence/vote binding mismatch");return e;
}
}
