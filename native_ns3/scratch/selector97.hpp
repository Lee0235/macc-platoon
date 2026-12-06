#pragma once
/* Stage97 P1: a deliberately interpretable, finite-candidate, feedback-driven
 * relay selector. All candidate observations must come from delivered signed
 * feedback; no ns-3 global state or future SUMO samples are inputs.
 * Scores are HEURISTIC deadline-delivery proxies, not calibrated probabilities.
 */
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace macc97select {
struct Observation {
    uint8_t uid=0;
    int64_t sampleMs=0;
    int xCm=0,yCm=0,speedCms=0;
    bool proposalReceived=false;
};
struct History {
    unsigned opportunities=0,received=0,proposals=0;
    Observation latest;bool hasLatest=false;
};
struct Estimate {
    uint8_t uid=0;
    double score=0,delivery=0,geo=0;
    bool available=false;
};
struct Choice {
    uint8_t chosen=0,previous=0;
    double previousScore=0,chosenScore=0,estimatedGainBytes=0;
    unsigned estimatedSwitchBytes=0;
    bool switched=false;
};
inline double clamp(double x,double lo,double hi){return std::max(lo,std::min(hi,x));}
inline Estimate estimate(uint8_t uid,const History& h,int64_t decisionMs,double rsuX,double rsuY){
    Estimate out;out.uid=uid;
    // Beta(1,1) smoothing: missing feedback is an observed missed opportunity.
    const double pFeedback=(h.received+1.0)/(h.opportunities+2.0);
    const double pProposal=(h.proposals+1.0)/(h.received+2.0);
    out.delivery=0.65*pFeedback+0.35*pProposal;
    if(h.hasLatest && decisionMs>=h.latest.sampleMs && decisionMs-h.latest.sampleMs<=2300){
        // SUMO lane is oriented in +x; signed self-reported speed is projected
        // from its *past* sample (no future mobility oracle).
        double lead=clamp((decisionMs-h.latest.sampleMs)/1000.0,0.0,2.3);
        double x=h.latest.xCm/100.0 + h.latest.speedCms/100.0*lead;
        double y=h.latest.yCm/100.0;
        double distance=std::hypot(x-rsuX,y-rsuY);
        out.geo=clamp(1.0-distance/250.0,0.,1.);
        out.available=true;
    }
    // A missing sample stays conservative, rather than making up geometry.
    out.score=0.70*out.delivery+0.30*out.geo;
    return out;
}
inline Choice select(const std::vector<uint8_t>& committee,uint8_t current,
                     const std::map<uint8_t,History>& history,int64_t decisionMs,
                     double rsuX,double rsuY,const std::string& mode,
                     unsigned roundsSinceSwitch=10,unsigned switchBytes=1500,
                     double failurePenaltyBytes=12000,double hysteresisBytes=300){
    if(mode!="fixed"&&mode!="score"&&mode!="cost")throw std::invalid_argument("invalid selector mode");
    if(committee.empty()||std::find(committee.begin(),committee.end(),current)==committee.end())
        throw std::invalid_argument("current leader outside committee");
    Choice out;out.chosen=current;out.previous=current;out.estimatedSwitchBytes=switchBytes;
    std::map<uint8_t,Estimate> candidates;
    for(auto uid:committee){auto found=history.find(uid);History blank;
        candidates[uid]=estimate(uid,found==history.end()?blank:found->second,decisionMs,rsuX,rsuY);
    }
    const auto base=candidates.at(current);out.previousScore=base.score;out.chosenScore=base.score;
    if(mode=="fixed")return out;
    for(auto uid:committee){
        if(uid==current||!candidates[uid].available)continue;
        auto candidate=candidates[uid];
        const double improvement=candidate.score-base.score;
        if(mode=="score"){
            if(candidate.score>out.chosenScore+1e-9){out.chosen=uid;out.chosenScore=candidate.score;}
        }else{
            // A switch must beat charged configuration and initialization cost
            // plus a hysteresis margin. Two rounds of residency avoid flapping.
            const double estimatedGain=improvement*failurePenaltyBytes;
            const bool worthwhile=roundsSinceSwitch>=2 &&
                estimatedGain>double(switchBytes)+hysteresisBytes;
            if(worthwhile && candidate.score>out.chosenScore+1e-9){
                out.chosen=uid;out.chosenScore=candidate.score;
            }
        }
    }
    out.switched=(out.chosen!=current);
    out.estimatedGainBytes=(out.chosenScore-base.score)*failurePenaltyBytes;
    return out;
}
} // namespace macc97select
