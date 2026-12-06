#include "../src/macc_platoon/stage98/shadow_process98.hpp"
#include "../src/macc_platoon/stage98/online_core98.hpp"
#include "../src/macc_platoon/stage98/selector98.hpp"
#include <cassert>
#include <cmath>
#include <iostream>
using namespace macc98;
int main(){
    macc98channel::CorrelatedShadow a(123,0.91),b(123,0.91),c(456,0.91);
    for(int t=0;t<500;t+=11){
        const double x=a.loss_db(1,7,t*0.2,5,200),y=b.loss_db(7,1,t*0.2,5,200);
        assert(x==y);
    }
    assert(a.loss_db(1,7,12.5,5,200)!=a.loss_db(1,8,12.5,5,200));
    assert(a.loss_db(1,7,12.5,5,200)!=c.loss_db(1,7,12.5,5,200));
    macc98channel::CorrelatedShadow one(12,.9);assert(one.loss_db(1,7,12.5,0,200)==0);
    Crypto crypto;
    Bytes sk(32,42);
    // Exact signature verification is checked with independently derived keys in Python.
    assert(Kind(LINK_PROBE)==11);
    std::vector<uint8_t> members={6,7,8,9};
    std::map<uint8_t,macc98select::History> h;
    for(int uid:members){auto &x=h[uid];x.received=2;x.opportunities=2;
        x.proposals=2;x.latest.uid=uid;x.latest.sampleMs=900;x.latest.xCm=49000;x.hasLatest=true;
        x.probeOpportunities=38;x.observedProbeSenders=(uid==7?38:12);}
    auto result=macc98select::select(members,6,h,1200,500,2,"cost",3);
    assert(result.chosen==7 && result.switched);
    assert(macc98select::select(members,6,h,1200,500,2,"cost",1).chosen==6);
    assert(macc98select::select(members,6,h,1200,500,2,"fixed",3).chosen==6);
    std::cout << "SHADOW98_DETERMINISTIC_AND_SELECTOR_REAL_OBSERVABLE\n";
}
