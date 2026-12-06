#pragma once
#include "shadow_process98.hpp"
#include "ns3/propagation-module.h"
#include "ns3/mobility-module.h"
#include "ns3/network-module.h"
#include "ns3/core-module.h"

namespace ns3 {
class Macc98CorrelatedShadowingLossModel : public PropagationLossModel {
public:
    static TypeId GetTypeId() {
        static TypeId tid=TypeId("ns3::Macc98CorrelatedShadowingLossModel")
            .SetParent<PropagationLossModel>().SetGroupName("Propagation")
            .AddConstructor<Macc98CorrelatedShadowingLossModel>()
            .AddAttribute("SigmaDb","Correlated per-link attenuation standard deviation (dB)",
                DoubleValue(5.0),MakeDoubleAccessor(&Macc98CorrelatedShadowingLossModel::m_sigma),
                MakeDoubleChecker<double>(0.0,20.0))
            .AddAttribute("StepMs","AR(1) sampling interval in milliseconds",
                DoubleValue(200.0),MakeDoubleAccessor(&Macc98CorrelatedShadowingLossModel::m_stepMs),
                MakeDoubleChecker<double>(20.0,1000.0));
        return tid;
    }
    static void Configure(uint64_t seed,double correlation) {
        s_seed=seed; s_rho=correlation;
    }
    Macc98CorrelatedShadowingLossModel():m_process(s_seed,s_rho) {}
protected:
    double DoCalcRxPower(double txDbm,Ptr<MobilityModel> a,Ptr<MobilityModel> b) const override {
        const auto na=a->GetObject<Node>(),nb=b->GetObject<Node>();
        if(!na||!nb||na->GetId()==nb->GetId()) return txDbm;
        return txDbm-m_process.loss_db(na->GetId(),nb->GetId(),Simulator::Now().GetSeconds(),m_sigma,m_stepMs);
    }
    int64_t DoAssignStreams(int64_t stream) override {(void)stream; return 0;}
private:
    double m_sigma=5.0,m_stepMs=200.0;
    macc98channel::CorrelatedShadow m_process;
    inline static uint64_t s_seed=1;
    inline static double s_rho=0.88;
};
} // namespace ns3
