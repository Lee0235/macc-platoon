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

namespace macc98select {
struct Observation {
    uint8_t uid=0;
    int64_t sampleMs=0;
    int xCm=0,yCm=0,speedCms=0;
    bool proposalReceived=false;
    uint32_t probeMask=0; // bit j indicates an actual signed on-air probe received from V(j+1)
};
struct History {
    unsigned opportunities=0,received=0,proposals=0;
    unsigned observedProbeSenders=0,probeOpportunities=0;
    Observation latest;bool hasLatest=false;
};
struct Estimate {
    uint8_t uid=0;
    double score=0,delivery=0,geo=0;
    bool available=false;
    double probeDelivery=0;
};
struct Choice {
    uint8_t chosen=0,previous=0;
    double previousScore=0,chosenScore=0,estimatedGainBytes=0;
    unsigned estimatedSwitchBytes=0;
    bool switched=false;
    /* Observability only: these fields never influence the decision. They let
     * an auditor separate "no candidate was better" from "a better candidate
     * existed but the cost gate refused it", and they record the gate itself.
     */
    uint8_t bestUid=0;double bestScore=0,bestGainBytes=0,gateBytes=0;
    const char* blockedBy="none";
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
    out.probeDelivery=(h.observedProbeSenders+1.0)/(h.probeOpportunities+2.0);
    out.score=0.70*out.delivery+0.30*out.geo;
    return out;
}
inline bool probe_mode(const std::string& m){
    return m=="cost"||m=="cost_bit_legacy"||m=="cost_no_geo"||
           m=="cost_no_residency"||m=="probe"||m=="opportunity"||m=="opportunity_no_residency";
}
inline bool gated_mode(const std::string& m){
    return m=="cost"||m=="cost_bit_legacy"||m=="cost_no_geo"||
           m=="cost_no_probe"||m=="cost_no_residency"||m=="cost_legacy"||m=="opportunity"||m=="opportunity_no_residency";
}
inline bool valid_mode(const std::string& m){
    return m=="fixed"||m=="score"||m=="distance"||m=="random"||
           m=="probe"||gated_mode(m);
}
// Explicit, deterministic policy-local PRNG: no ns-3 stream is consumed.
inline uint32_t mix32(uint32_t x){
    x^=x>>16; x*=0x7feb352du; x^=x>>15; x*=0x846ca68bu; x^=x>>16; return x;
}
// Heuristic independent-link quorum tail. This is not a calibrated probability.
inline double quorum_tail(unsigned n,unsigned q,double p){
    if(q<=1)return 1.;
    if(q>n)return 0.;
    double total=0.,choose=1.;
    for(unsigned k=0;k<n;k++){
        if(k>=q-1)total+=choose*std::pow(p,int(k))*std::pow(1.-p,int(n-1-k));
        if(k<n-1)choose=choose*double(n-1-k)/double(k+1);
    }
    return clamp(total,0.,1.);
}
inline Estimate policy_estimate(uint8_t uid,const History& h,int64_t t,double x,double y,
                                const std::string& mode,unsigned n,unsigned q,
                                uint32_t policySeed,unsigned decisionIndex){
    auto e=estimate(uid,h,t,x,y);
    if(probe_mode(mode)){
        if(h.probeOpportunities==0){
            e.available=false;
            if(mode=="cost"||mode=="cost_bit_legacy"||mode=="cost_no_residency")return e;
        }
        // Retain a consistent conservative prior for the current leader too.
        if(mode=="probe")e.score=e.probeDelivery;
        else if(mode=="cost_no_geo")e.score=(.75*e.probeDelivery+.15*e.delivery)/.90;
        else if(mode=="opportunity"||mode=="opportunity_no_residency")e.score=quorum_tail(n,q,e.probeDelivery)*e.delivery;
        else e.score=.75*e.probeDelivery+.15*e.delivery+.10*e.geo;
    }else if(mode=="cost_no_probe")e.score=(.15*e.delivery+.10*e.geo)/.25;
    else if(mode=="distance")e.score=e.geo;
    else if(mode=="random")
        e.score=double(mix32(policySeed^(uint32_t(decisionIndex)*0x9e3779b9u)^uint32_t(uid)))/4294967296.;
    return e;
}
inline Choice select(const std::vector<uint8_t>& committee,uint8_t current,
                     const std::map<uint8_t,History>& history,int64_t decisionMs,
                     double rsuX,double rsuY,const std::string& mode,
                     unsigned roundsSinceSwitch=10,unsigned switchBytes=1500,
                     double failurePenaltyBytes=12000,double hysteresisBytes=300,
                     double observedGainMultiplierBytes=24000,
                     unsigned fleetSize=20,unsigned stateQuorum=13,
                     uint32_t policySeed=1,unsigned decisionIndex=0){
    if(!valid_mode(mode))throw std::invalid_argument("invalid selector mode");
    if(committee.empty()||std::find(committee.begin(),committee.end(),current)==committee.end())
        throw std::invalid_argument("current leader outside committee");
    Choice out;out.chosen=current;out.previous=current;out.estimatedSwitchBytes=switchBytes;
    std::map<uint8_t,Estimate> candidates;
    for(auto uid:committee){auto found=history.find(uid);History blank;
        candidates[uid]=policy_estimate(uid,found==history.end()?blank:found->second,
            decisionMs,rsuX,rsuY,mode,fleetSize,stateQuorum,policySeed,decisionIndex);
    }
    const auto base=candidates.at(current);out.previousScore=base.score;out.chosenScore=base.score;
    const double gainMultiplier=(gated_mode(mode)&&mode!="cost_legacy"?observedGainMultiplierBytes:failurePenaltyBytes);
    /* Pure observability: the best alternative an omniscient-with-observed-data
     * RSU could have picked, independent of the cost gate. */
    out.bestUid=current;out.bestScore=base.score;
    bool alternativeAvailable=false;
    for(auto uid:committee){
        if(uid==current||!candidates[uid].available)continue;
        alternativeAvailable=true;
        if(candidates[uid].score>out.bestScore+1e-9){out.bestUid=uid;out.bestScore=candidates[uid].score;}
    }
    out.bestGainBytes=(out.bestScore-base.score)*gainMultiplier;
    out.gateBytes=double(switchBytes)+hysteresisBytes;
    if(mode=="fixed"){out.blockedBy="fixed_mode";return out;}
    for(auto uid:committee){
        if(uid==current||!candidates[uid].available)continue;
        auto candidate=candidates[uid];
        const double improvement=candidate.score-base.score;
        if(!gated_mode(mode)){
            if(candidate.score>out.chosenScore+1e-9){out.chosen=uid;out.chosenScore=candidate.score;}
        }else{
            // A switch must beat charged configuration and initialization cost
            // plus a hysteresis margin. Two rounds of residency avoid flapping.
            const double estimatedGain=improvement*gainMultiplier;
            const bool worthwhile=(mode=="cost_no_residency"||mode=="opportunity_no_residency"||roundsSinceSwitch>=2) &&
                estimatedGain>double(switchBytes)+hysteresisBytes;
            if(worthwhile && candidate.score>out.chosenScore+1e-9){
                out.chosen=uid;out.chosenScore=candidate.score;
            }
        }
    }
    out.switched=(out.chosen!=current);
    out.estimatedGainBytes=(out.chosenScore-base.score)*gainMultiplier;
    if(out.switched)out.blockedBy="switched";
    else if(!alternativeAvailable)out.blockedBy="no_available_alternative";
    else if(out.bestUid==current)out.blockedBy="not_better";
    else if(gated_mode(mode)&&mode!="cost_no_residency"&&mode!="opportunity_no_residency"&&roundsSinceSwitch<2)out.blockedBy="residency";
    else out.blockedBy="break_even";
    return out;
}
} // namespace macc98select
