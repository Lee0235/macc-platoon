#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <map>
#include <utility>

namespace macc98channel {
inline uint64_t mix(uint64_t x) {
    x+=0x9e3779b97f4a7c15ULL;
    x=(x^(x>>30))*0xbf58476d1ce4e5b9ULL;
    x=(x^(x>>27))*0x94d049bb133111ebULL;
    return x^(x>>31);
}
inline double uniform(uint64_t x) {
    return (double((mix(x)>>11)+1))/(9007199254740993.0);
}
inline double noise(uint64_t seed,uint32_t a,uint32_t b,uint64_t slot) {
    if(a>b) std::swap(a,b);
    uint64_t key=mix(seed^((uint64_t(a)+1)<<40)^((uint64_t(b)+1)<<24)^slot);
    return std::sqrt(-2.0*std::log(uniform(key)))*
           std::cos(6.283185307179586*uniform(key^0x27d4eb2dU));
}
class CorrelatedShadow {
    struct Value {int64_t slot=-1;double z=0;};
    uint64_t seed;
    double rho;
    mutable std::map<std::pair<uint32_t,uint32_t>,Value> cache;
public:
    explicit CorrelatedShadow(uint64_t s=1,double r=0.88):seed(s),rho(r) {}
    double standardized(uint32_t a,uint32_t b,int64_t slot) const {
        if(a>b)std::swap(a,b);
        if(slot<0)slot=0;
        auto &v=cache[{a,b}];
        if(v.slot>slot){v.slot=-1;v.z=0;}
        for(int64_t k=v.slot+1;k<=slot;k++){
            const double white=noise(seed,a,b,uint64_t(k));
            v.z=(k==0)?white:(rho*v.z+std::sqrt(1-rho*rho)*white);
        }
        v.slot=slot;
        return v.z;
    }
    double loss_db(uint32_t a,uint32_t b,double time_s,double std_db,double step_ms) const {
        const int64_t step=int64_t(std::floor(time_s*1000.0/step_ms));
        return std::max(-12.0,std::min(30.0,std_db*standardized(a,b,step)));
    }
};
} // namespace macc98channel
