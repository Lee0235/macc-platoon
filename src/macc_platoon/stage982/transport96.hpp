#pragma once
/* Stage96 recoverable, lossless byte transport. Dynamic libz binding avoids
 * imposing an undocumented -lz option on ns-3.38 scratch executables. The
 * caller ALWAYS authenticates decompressed proposal bytes with Ed25519.
 * Test-only C++17 header; not a standalone reliable broadcast protocol.
 */
#include <zlib.h>
#include <dlfcn.h>
#include <vector>
#include <cstdint>
#include <stdexcept>
#include <algorithm>
#include <string>
#include <set>

namespace macc96 {
using Bytes=std::vector<uint8_t>;
inline void insist(bool ok,const std::string& why){if(!ok)throw std::runtime_error("Stage96 transport: "+why);}
class Zlib {
    void* handle=nullptr;
    using Bound=uLong(*)(uLong);
    using Compress=int(*)(Bytef*,uLongf*,const Bytef*,uLong,int);
    using Decompress=int(*)(Bytef*,uLongf*,const Bytef*,uLong);
    Bound bound=nullptr;Compress compress=nullptr;Decompress decompress=nullptr;
public:
    Zlib(){
        handle=dlopen("libz.so.1",RTLD_NOW|RTLD_LOCAL);
        if(!handle)handle=dlopen("libz.so",RTLD_NOW|RTLD_LOCAL);
        insist(handle!=nullptr,"libz.so.1 missing; install zlib1g/zlib1g-dev");
        bound=reinterpret_cast<Bound>(dlsym(handle,"compressBound"));
        compress=reinterpret_cast<Compress>(dlsym(handle,"compress2"));
        decompress=reinterpret_cast<Decompress>(dlsym(handle,"uncompress"));
        insist(bound&&compress&&decompress,"missing libz compression symbol");
    }
    Zlib(const Zlib&)=delete;Zlib& operator=(const Zlib&)=delete;
    ~Zlib(){if(handle)dlclose(handle);}
    Bytes deflate(const Bytes& source){
        insist(!source.empty()&&source.size()<=100000,"invalid compression source");
        Bytes result(bound(uLong(source.size())));
        uLongf produced=uLongf(result.size());
        insist(compress(result.data(),&produced,source.data(),uLong(source.size()),6)==Z_OK,"zlib compress failed");
        result.resize(produced);return result;
    }
    Bytes inflate(const Bytes& encoded,size_t expected){
        insist(!encoded.empty()&&encoded.size()<=100000&&expected>0&&expected<=100000,"invalid inflate length");
        Bytes result(expected);uLongf output=uLongf(expected);
        insist(decompress(result.data(),&output,encoded.data(),uLong(encoded.size()))==Z_OK&&output==expected,
               "decompression failure, oversized or altered proposal");
        return result;
    }
};
inline std::vector<unsigned> missing(const std::vector<bool>& received,unsigned total){
    insist(total>0&&total<=200,"fragment count out of range");
    std::vector<unsigned> out;
    for(unsigned i=0;i<total;i++)if(i>=received.size()||!received[i])out.push_back(i);
    return out;
}
inline std::string list(const std::vector<unsigned>& parts){
    std::string out;std::set<unsigned> unique;
    for(unsigned i:parts){insist(i<200&&unique.insert(i).second,"duplicate/out-of-range requested fragment");
        if(!out.empty())out+=';';out+=std::to_string(i);}
    return out;
}
inline std::vector<unsigned> parse(const std::string& s,unsigned total){
    insist(total>0&&total<=200,"invalid recovery total");
    if(s=="ALL"){std::vector<unsigned> out;for(unsigned i=0;i<total;i++)out.push_back(i);return out;}
    insist(!s.empty(),"empty NACK request");std::vector<unsigned> out;std::set<unsigned> seen;
    size_t start=0;while(start<s.size()){
        size_t end=s.find(';',start);auto token=s.substr(start,end==std::string::npos?end:end-start);
        insist(!token.empty()&&std::all_of(token.begin(),token.end(),[](char c){return c>='0'&&c<='9';}),"bad NACK index");
        auto i=std::stoul(token);insist(i<total&&seen.insert(unsigned(i)).second,"NACK index invalid/duplicate");
        out.push_back(unsigned(i));if(end==std::string::npos)break;start=end+1;
    }
    insist(!out.empty()&&list(out)==s,"noncanonical NACK list");return out;
}
}
