/*
 * MACC-Platoon Stage 8 -- native ns-3 802.11p workload replay / recovery.
 *
 * This is REAL ns-3 Wi-Fi MAC/PHY/UDP packet simulation when compiled in ns-3,
 * NOT the synthetic Python channel.  SUMO FCD mobility is an input; this file
 * does NOT launch SUMO.  Replay workload generation is OPEN LOOP, so delivery
 * alone is not a new consensus outcome.  The native recovery mode implements
 * NACK and receiver-requested fallback, but it does not implement the entire
 * consensus application / authenticate NACK senders cryptographically.
 *
 * Target: ns-3 with 'wave', 'wifi', 'internet' and 'mobility' modules (3.4x).
 * Place inside <ns-3>/scratch/macc-stage8.cc and run via ./ns3 run ...
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/mobility-module.h"
#include "ns3/internet-module.h"
#include "ns3/wifi-module.h"
#include "ns3/wave-module.h"
#include "ns3/yans-wifi-helper.h"
#include "ns3/udp-socket-factory.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cmath>
#include <iterator>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <filesystem>

using namespace ns3;
namespace fs = std::filesystem;

namespace {
constexpr uint32_t MAGIC = 0x4d414343; // 'MACC'
constexpr uint8_t DATA = 1;
constexpr uint8_t NACK = 2;
constexpr uint8_t FALLBACK = 3;
constexpr uint16_t PORT = 9099;
constexpr uint16_t HEADER_SIZE = 16;

struct Flow {
    uint32_t id = 0;
    double sendS = 0.;
    int source = -1;
    std::vector<int> recipients;
    bool broadcast = false;
    std::string tag;
    int round = 0;
    std::vector<uint8_t> payload;
};

struct Reception {
    std::vector<std::vector<uint8_t>> fragments;
    std::vector<bool> got;
    bool complete = false;
    uint32_t nackAttempts = 0;
    uint32_t fallbackAttempts = 0;
};

std::vector<std::string> g_names;
std::map<std::string, int> g_ids;
std::vector<Flow> g_flows;
std::map<uint32_t, std::size_t> g_flowIndices;
std::map<std::pair<uint32_t,int>, Reception> g_rx;
NodeContainer g_nodes;
std::vector<Ptr<Socket>> g_sockets;
std::vector<Ipv4Address> g_ip;
std::vector<Ptr<ConstantPositionMobilityModel>> g_position;
std::ofstream g_tx;
std::ofstream g_delivered;
fs::path g_deliveryDir;
uint32_t g_chunkSize = 900;
double g_gapMs = 1.5;
double g_nackDelayMs = 35.0;
double g_nackPeriodMs = 75.0;
uint32_t g_maxNacks = 3;
std::string g_mode = "replay";
double g_deadlineMs = 420.0;
uint64_t g_appTxBytes = 0;
uint64_t g_appTxPackets = 0;

std::vector<std::string> Split(const std::string& value, char sep) {
    std::vector<std::string> parts;
    std::stringstream ss(value);
    std::string item;
    while (std::getline(ss, item, sep)) parts.push_back(item);
    return parts;
}

void AddU16(std::vector<uint8_t>& b, uint16_t x) {
    b.push_back(uint8_t(x >> 8)); b.push_back(uint8_t(x));
}
void AddU32(std::vector<uint8_t>& b, uint32_t x) {
    b.push_back(uint8_t(x >> 24)); b.push_back(uint8_t(x >> 16));
    b.push_back(uint8_t(x >> 8)); b.push_back(uint8_t(x));
}
uint16_t ReadU16(const std::vector<uint8_t>& b, size_t o) {
    return (uint16_t(b[o]) << 8) | b[o+1];
}
uint32_t ReadU32(const std::vector<uint8_t>& b, size_t o) {
    return (uint32_t(b[o]) << 24) | (uint32_t(b[o+1]) << 16)
           | (uint32_t(b[o+2]) << 8) | b[o+3];
}

const Flow& GetFlow(uint32_t id) {
    auto it = g_flowIndices.find(id);
    if (it == g_flowIndices.end()) throw std::runtime_error("unknown flow ID");
    return g_flows.at(it->second);
}

uint16_t SegmentCount(const Flow& f) {
    std::size_t n = (f.payload.size() + g_chunkSize - 1) / g_chunkSize;
    if (n == 0 || n > 400 || n > UINT16_MAX)
        throw std::runtime_error("flow has too many or zero chunks");
    return static_cast<uint16_t>(n);
}

void LoadWorkload(const std::string& filename, bool proposalsOnly) {
    std::ifstream inp(filename);
    if (!inp) throw std::runtime_error("cannot open workload manifest: " + filename);
    std::string line;
    if (!std::getline(inp, line)) throw std::runtime_error("workload manifest header missing");
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line !=
        "flow_id,send_s,source,targets,kind,round,tag,payload_file,sha256,payload_bytes,strategy,evidence_mode")
        throw std::runtime_error("unsupported or malformed workload schema");
    fs::path root = fs::absolute(filename).parent_path();
    while (std::getline(inp, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        auto p = Split(line, ',');
        if (p.size() != 12) throw std::runtime_error("bad workload CSV row");
        if (proposalsOnly && (p[6] != "proposal" || p[4] != "broadcast")) continue;
        Flow f;
        f.id = static_cast<uint32_t>(std::stoul(p[0]));
        f.sendS = std::stod(p[1]);
        f.tag = p[6];
        f.round = std::stoi(p[5]);
        if (!std::isfinite(f.sendS) || f.sendS < 0) throw std::runtime_error("bad flow time");
        if (!g_ids.count(p[2])) throw std::runtime_error("unknown source: " + p[2]);
        f.source = g_ids.at(p[2]);
        f.broadcast = p[4] == "broadcast";
        if (!f.broadcast && p[4] != "unicast") throw std::runtime_error("bad flow kind");
        for (auto& dest : Split(p[3], ';')) {
            if (!g_ids.count(dest)) throw std::runtime_error("unknown target: " + dest);
            int ix = g_ids.at(dest);
            if (ix == f.source) throw std::runtime_error("sending flow to self");
            f.recipients.push_back(ix);
        }
        if (f.recipients.empty()) throw std::runtime_error("flow missing targets");
        fs::path rel(p[7]);
        if (rel.is_absolute() || rel.empty() || *rel.begin() != "payloads" ||
            rel.string().find("..") != std::string::npos)
            throw std::runtime_error("unsafe payload path");
        std::ifstream bin(root / rel, std::ios::binary);
        if (!bin) throw std::runtime_error("payload file missing: " + (root / rel).string());
        f.payload = std::vector<uint8_t>(std::istreambuf_iterator<char>(bin), {});
        if (f.payload.size() != std::stoul(p[9])) throw std::runtime_error("payload size mismatch");
        SegmentCount(f);
        if (g_flowIndices.count(f.id)) throw std::runtime_error("duplicate flow id");
        g_flowIndices[f.id] = g_flows.size();
        g_flows.push_back(std::move(f));
    }
    if (g_flows.empty()) throw std::runtime_error("workload contains no applicable flows");
}

void LoadMobility(const std::string& filename, double& lastTime) {
    std::ifstream inp(filename);
    if (!inp) throw std::runtime_error("cannot open SUMO mobility CSV");
    std::string line;
    if (!std::getline(inp, line)) throw std::runtime_error("mobility header missing");
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line != "time_s,node,x_m,y_m,speed_mps,active")
        throw std::runtime_error("unsupported mobility CSV columns");
    for (size_t i = 0; i < g_names.size(); ++i) {
        g_position.push_back(CreateObject<ConstantPositionMobilityModel>());
        g_nodes.Get(i)->AggregateObject(g_position.back());
        g_position.back()->SetPosition(Vector(1e7 + i*100., 0, 0));
    }
    std::map<std::pair<double,int>,bool> seen;
    lastTime = 0.;
    while (std::getline(inp, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        auto p = Split(line, ',');
        if (p.size() != 6) throw std::runtime_error("bad mobility row");
        if (!g_ids.count(p[1]) || p[1] == "RSU")
            throw std::runtime_error("unexpected mobility identity");
        double t = std::stod(p[0]);
        double x = std::stod(p[2]), y = std::stod(p[3]);
        if (t < 0 || !std::isfinite(t) || !std::isfinite(x) || !std::isfinite(y))
            throw std::runtime_error("nonfinite mobility event");
        int i = g_ids.at(p[1]);
        if (seen[std::make_pair(t, i)]) throw std::runtime_error("duplicate mobility row");
        seen[std::make_pair(t, i)] = true;
        if (p[5] != "0" && p[5] != "1") throw std::runtime_error("bad active flag");
        if (p[5] == "0") x = 1e7 + i*100.;
        Simulator::Schedule(Seconds(t), &ConstantPositionMobilityModel::SetPosition,
                            g_position.at(i), Vector(x,y,0));
        lastTime = std::max(lastTime, t);
    }
}

// UDP application envelope: magic(4), id(4), segment(2), total(2),
// kind(1), reserved(1), size(2) = 16 bytes. All integers network order.
void Tx(uint32_t id, int sender, int target, uint8_t kind, uint16_t segment,
        uint16_t total, const std::vector<uint8_t>& data) {
    if (data.size() > UINT16_MAX) throw std::runtime_error("oversized datagram");
    std::vector<uint8_t> wire;
    wire.reserve(HEADER_SIZE + data.size());
    AddU32(wire, MAGIC); AddU32(wire, id);
    AddU16(wire, segment); AddU16(wire, total);
    wire.push_back(kind); wire.push_back(0);
    AddU16(wire, static_cast<uint16_t>(data.size()));
    wire.insert(wire.end(), data.begin(), data.end());
    Ipv4Address ip = target < 0 ? Ipv4Address("255.255.255.255") : g_ip.at(target);
    Ptr<Packet> pkt = Create<Packet>(wire.data(), wire.size());
    int sent = g_sockets.at(sender)->SendTo(pkt, 0, InetSocketAddress(ip, PORT));
    if (sent >= 0) {
        g_appTxBytes += wire.size(); g_appTxPackets++;
        g_tx << std::fixed << std::setprecision(6) << Simulator::Now().GetSeconds()
             << ',' << id << ',' << g_names.at(sender) << ','
             << (target < 0 ? "BCAST" : g_names.at(target)) << ','
             << int(kind) << ',' << segment << ',' << wire.size() << '\n';
    }
}

void DataFragment(uint32_t id, int dest, uint16_t segment) {
    const Flow& f = GetFlow(id);
    uint16_t total = SegmentCount(f);
    if (segment >= total) return;
    auto lo = f.payload.begin() + std::size_t(segment)*g_chunkSize;
    auto hi = f.payload.begin() + std::min(f.payload.size(), (std::size_t(segment)+1)*g_chunkSize);
    Tx(f.id, f.source, dest, DATA, segment, total, std::vector<uint8_t>(lo, hi));
}

void StartFlow(uint32_t id) {
    const Flow& f = GetFlow(id);
    uint16_t n = SegmentCount(f);
    for (uint16_t i = 0; i < n; ++i) {
        if (f.broadcast) {
            Simulator::Schedule(MilliSeconds(g_gapMs * i), &DataFragment, id, -1, i);
        } else {
            for (auto dst : f.recipients)
                Simulator::Schedule(MilliSeconds(g_gapMs * i), &DataFragment, id, dst, i);
        }
    }
}

bool IsRecipient(const Flow& f, int idx) {
    return std::find(f.recipients.begin(), f.recipients.end(), idx) != f.recipients.end();
}

Reception& State(uint32_t id, int node) {
    auto key = std::make_pair(id, node);
    auto& s = g_rx[key];
    if (s.got.empty()) {
        const auto n = SegmentCount(GetFlow(id));
        s.got.resize(n, false);
        s.fragments.resize(n);
    }
    return s;
}

void RequestNack(uint32_t id, int receiver) {
    const Flow& f = GetFlow(id);
    auto& s = State(id, receiver);
    if (s.complete || s.nackAttempts >= g_maxNacks ||
        Simulator::Now().GetSeconds() > f.sendS + g_deadlineMs/1000.) return;
    s.nackAttempts++;
    std::vector<uint8_t> missing;
    for (uint16_t i = 0; i < s.got.size(); i++)
        if (!s.got[i]) AddU16(missing, i);
    if (!missing.empty()) Tx(id, receiver, f.source, NACK, 0, SegmentCount(f), missing);
}

void RequestFallback(uint32_t id, int receiver) {
    const Flow& f = GetFlow(id);
    auto& s = State(id, receiver);
    if (s.complete || s.fallbackAttempts >= 2 ||
        Simulator::Now().GetSeconds() > f.sendS + g_deadlineMs/1000.) return;
    s.fallbackAttempts++;
    Tx(id, receiver, f.source, FALLBACK, 0, SegmentCount(f), {});
}

void HandleRx(Ptr<Socket> socket) {
    int receiver = -1;
    for (size_t i = 0; i < g_sockets.size(); ++i)
        if (g_sockets[i] == socket) { receiver = static_cast<int>(i); break; }
    if (receiver < 0) return;
    Address from;
    Ptr<Packet> pkt;
    while ((pkt = socket->RecvFrom(from))) {
        if (pkt->GetSize() < HEADER_SIZE || !InetSocketAddress::IsMatchingType(from)) continue;
        Ipv4Address remote = InetSocketAddress::ConvertFrom(from).GetIpv4();
        int sender = -1;
        for (size_t i = 0; i < g_ip.size(); ++i)
            if (g_ip[i] == remote) { sender = static_cast<int>(i); break; }
        if (sender < 0) continue;
        std::vector<uint8_t> wire(pkt->GetSize());
        pkt->CopyData(wire.data(), wire.size());
        if (ReadU32(wire, 0) != MAGIC) continue;
        uint32_t id = ReadU32(wire, 4);
        if (!g_flowIndices.count(id)) continue;
        const Flow& f = GetFlow(id);
        uint16_t segment = ReadU16(wire, 8);
        uint16_t total = ReadU16(wire, 10);
        uint8_t kind = wire[12];
        uint16_t length = ReadU16(wire, 14);
        if (HEADER_SIZE + size_t(length) != wire.size() || total != SegmentCount(f)) continue;
        std::vector<uint8_t> payload(wire.begin() + HEADER_SIZE, wire.end());
        if (kind == DATA) {
            if (sender != f.source || !IsRecipient(f, receiver) || segment >= total) continue;
            auto& s = State(id, receiver);
            if (!s.got[segment]) {
                s.got[segment] = true;
                s.fragments[segment] = std::move(payload);
            }
            if (!s.complete && std::all_of(s.got.begin(), s.got.end(), [](bool x){return x;})) {
                std::vector<uint8_t> assembled;
                for (auto& part : s.fragments) assembled.insert(assembled.end(), part.begin(), part.end());
                // Byte comparison against the manifest input is a transport
                // integrity check only; independent signatures are checked
                // later in the Python result verifier.
                if (assembled != f.payload) continue;
                s.complete = true;
                std::string file = std::to_string(id) + "_" + g_names.at(receiver) + ".bin";
                std::ofstream bin(g_deliveryDir/file, std::ios::binary);
                bin.write(reinterpret_cast<const char*>(assembled.data()), assembled.size());
                bin.close();
                g_delivered << id << ',' << g_names.at(receiver) << ',' << std::fixed
                            << std::setprecision(6) << Simulator::Now().GetSeconds()
                            << ',' << assembled.size() << ',' << file << '\n';
            }
        } else if (g_mode != "replay" && receiver == f.source && IsRecipient(f, sender)) {
            // NACK and fallback are network-borne UDP control frames. Sender
            // identity is checked against observed IP and assigned committee
            // recipients, but not cryptographically authenticated here.
            if (kind == NACK && g_mode != "none" && payload.size()%2 == 0) {
                std::set<uint16_t> unique;
                for (size_t i = 0; i < payload.size(); i += 2)
                    unique.insert(ReadU16(payload, i));
                size_t sequence = 0;
                for (auto idx : unique)
                    if (idx < total)
                        Simulator::Schedule(MilliSeconds(g_gapMs * (sequence++)),
                                            &DataFragment, id, sender, idx);
            } else if (kind == FALLBACK && g_mode == "fallback" && payload.empty()) {
                for (uint16_t i = 0; i < total; ++i)
                    Simulator::Schedule(MilliSeconds(g_gapMs * i),
                                        &DataFragment, id, sender, i);
            }
        }
    }
}

} // namespace

int main(int argc, char** argv) {
    std::string workload, mobility, out = "stage8_ns3_results";
    std::string mode = "replay";
    uint32_t seed = 1, run = 1, maxNacks = 3, chunk = 900;
    double rsuX = 500., rsuY = 2., power = 20., exponent = 2.7;
    double gapMs = 1.5, nackDelay = 35., nackPeriod = 75., deadlineMs = 420.;
    bool pcap = true;
    CommandLine cmd(__FILE__);
    cmd.AddValue("workload", "Stage8 generated workload.csv", workload);
    cmd.AddValue("mobility", "SUMO converted mobility.csv", mobility);
    cmd.AddValue("out", "Result directory", out);
    cmd.AddValue("mode", "replay, none, nack, fallback", mode);
    cmd.AddValue("seed", "ns-3 RNG seed", seed);
    cmd.AddValue("run", "ns-3 independent RNG run", run);
    cmd.AddValue("rsuX", "RSU x coordinate, meters", rsuX);
    cmd.AddValue("rsuY", "RSU y coordinate, meters", rsuY);
    cmd.AddValue("txPowerDbm", "PHY transmit power, dBm", power);
    cmd.AddValue("pathLossExponent", "log-distance attenuation exponent", exponent);
    cmd.AddValue("chunkBytes", "Max application bytes per UDP fragment", chunk);
    cmd.AddValue("chunkGapMs", "Gap between emitted fragments, ms", gapMs);
    cmd.AddValue("nackDelayMs", "Delay before first NACK after final fragment, ms", nackDelay);
    cmd.AddValue("nackPeriodMs", "Gap between NACK attempts, ms", nackPeriod);
    cmd.AddValue("maxNacks", "Maximum attempts to NACK missing fragments", maxNacks);
    cmd.AddValue("deadlineMs", "Application round deadline in ms", deadlineMs);
    cmd.AddValue("pcap", "Enable native ns-3 MAC/PHY pcap", pcap);
    cmd.Parse(argc, argv);
    if (workload.empty() || mobility.empty()) {
        std::cerr << "Provide --workload and --mobility\n"; return 2;
    }
    if (mode != "replay" && mode != "none" && mode != "nack" && mode != "fallback") {
        std::cerr << "Unknown native run mode\n"; return 2;
    }
    if (chunk < 64 || chunk > 1200 || exponent <= 1. ||
        maxNacks > 10 || nackPeriod < 5 || deadlineMs <= 0) return 2;
    g_mode = mode; g_chunkSize = chunk; g_gapMs = gapMs;
    g_nackDelayMs = nackDelay; g_nackPeriodMs = nackPeriod;
    g_maxNacks = maxNacks; g_deadlineMs = deadlineMs;
    RngSeedManager::SetSeed(seed);
    RngSeedManager::SetRun(run);
    try {
        // The exported MACC prototype names its vehicles V001..Vnnn.
        // Infer identities from manifest, never from FCD (other road users may
        // appear in SUMO and must not gain a protocol identity).
        std::ifstream fh(workload);
        std::string line;
        if (!std::getline(fh, line)) throw std::runtime_error("empty workload");
        std::set<std::string> nodeSet = {"RSU"};
        while (std::getline(fh, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            auto fields = Split(line, ',');
            if (fields.size() != 12) continue;
            nodeSet.insert(fields[2]);
            for (auto& dst : Split(fields[3], ';')) nodeSet.insert(dst);
        }
        // A node present in SUMO but not transmitting must still occupy
        // wireless channel as a potential receiver. Include all FCD node IDs.
        std::ifstream mf(mobility);
        if (!std::getline(mf, line)) throw std::runtime_error("empty mobility");
        while (std::getline(mf, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            auto fields = Split(line, ',');
            if (fields.size() == 6) nodeSet.insert(fields[1]);
        }
        g_names.assign(nodeSet.begin(), nodeSet.end());
        for (size_t i = 0; i < g_names.size(); ++i) g_ids[g_names[i]] = i;
        LoadWorkload(workload, mode != "replay");
        fs::create_directories(out);
        g_deliveryDir = fs::path(out)/"deliveries";
        fs::create_directories(g_deliveryDir);
        g_tx.open(fs::path(out)/"tx.csv");
        g_delivered.open(fs::path(out)/"delivered.csv");
        if (!g_tx || !g_delivered) throw std::runtime_error("cannot open outputs");
        g_tx << "time_s,flow_id,source,target,kind,fragment,app_wire_bytes\n";
        g_delivered << "flow_id,receiver,complete_s,app_bytes,file\n";

        g_nodes.Create(g_names.size());
        double maxMobTime = 0.;
        LoadMobility(mobility, maxMobTime);
        // Place RSU at a fixed roadside coordinate.
        int rsu = g_ids.at("RSU");
        g_position[rsu]->SetPosition(Vector(rsuX,rsuY,0));

        YansWifiChannelHelper channel;
        channel.SetPropagationDelay("ns3::ConstantSpeedPropagationDelayModel");
        channel.AddPropagationLoss("ns3::LogDistancePropagationLossModel",
                                   "Exponent", DoubleValue(exponent));
        YansWifiPhyHelper phy;
        phy.SetChannel(channel.Create());
        phy.Set("TxPowerStart", DoubleValue(power));
        phy.Set("TxPowerEnd", DoubleValue(power));
        Wifi80211pHelper wifi = Wifi80211pHelper::Default();
        wifi.SetRemoteStationManager("ns3::ConstantRateWifiManager",
                                     "DataMode", StringValue("OfdmRate6MbpsBW10MHz"),
                                     "ControlMode", StringValue("OfdmRate6MbpsBW10MHz"));
        NqosWaveMacHelper mac = NqosWaveMacHelper::Default();
        NetDeviceContainer devices = wifi.Install(phy, mac, g_nodes);
        InternetStackHelper internet;
        internet.Install(g_nodes);
        Ipv4AddressHelper ip;
        ip.SetBase("10.1.0.0", "255.255.0.0");
        Ipv4InterfaceContainer iface = ip.Assign(devices);
        for (size_t i = 0; i < g_names.size(); ++i) {
            g_ip.push_back(iface.GetAddress(i));
            Ptr<Socket> s = Socket::CreateSocket(g_nodes.Get(i), UdpSocketFactory::GetTypeId());
            s->SetAllowBroadcast(true);
            if (s->Bind(InetSocketAddress(Ipv4Address::GetAny(), PORT)) < 0)
                throw std::runtime_error("UDP port binding failed");
            s->SetRecvCallback(MakeCallback(&HandleRx));
            g_sockets.push_back(s);
        }
        if (pcap) phy.EnablePcapAll((fs::path(out)/"macc-80211p").string(), true);

        double finalTime = 0.;
        for (const auto& f : g_flows) {
            Simulator::Schedule(Seconds(f.sendS), &StartFlow, f.id);
            auto n = SegmentCount(f);
            finalTime = std::max(finalTime, f.sendS + n*g_gapMs/1000.);
            if (mode != "replay") {
                for (auto to : f.recipients) {
                    // Expected proposal is part of the committee round
                    // metadata. Thus a receiver can NACK even if all DATA
                    // fragments are lost; no oracle receiver-data access.
                    double first = f.sendS + n*g_gapMs/1000. + nackDelay/1000.;
                    if (mode == "nack" || mode == "fallback") {
                        for (uint32_t step = 0; step < maxNacks; ++step)
                            Simulator::Schedule(Seconds(first + step*nackPeriod/1000.
                                  + .0005 * (to % 11)), &RequestNack, f.id, to);
                    }
                    if (mode == "fallback") {
                        double t = first + maxNacks*nackPeriod/1000.;
                        for (unsigned k = 0; k < 2; ++k)
                            Simulator::Schedule(Seconds(t + k*.055 + .0005*(to%11)),
                                                &RequestFallback, f.id, to);
                    }
                }
                finalTime = std::max(finalTime, f.sendS + deadlineMs/1000.);
            }
        }
        Simulator::Stop(Seconds(finalTime + .75));
        Simulator::Run();
        Simulator::Destroy();
        g_tx.flush(); g_delivered.flush();
        std::ofstream summary(fs::path(out)/"native_run.json");
        summary << "{\n  \"simulator\": \"ns-3\",\n"
                << "  \"wireless\": \"ns3_WiFi_80211p_OCB_10MHz\",\n"
                << "  \"network_mode\": \"" << mode << "\",\n"
                << "  \"seed\": " << seed << ",\n  \"rng_run\": " << run << ",\n"
                << "  \"flow_count\": " << g_flows.size() << ",\n"
                << "  \"app_tx_packets\": " << g_appTxPackets << ",\n"
                << "  \"app_tx_bytes\": " << g_appTxBytes << ",\n"
                << "  \"app_layer_fragment_header_bytes\": " << HEADER_SIZE << ",\n"
                << "  \"results_need_python_verification\": true,\n"
                << "  \"open_loop\": " << (mode == "replay" ? "true" : "false") << "\n}\n";
        std::cout << "Finished native 802.11p experiment: " << out << "\n";
        return 0;
    } catch (const std::exception& err) {
        std::cerr << "Stage8 ns-3 error: " << err.what() << '\n';
        Simulator::Destroy();
        return 1;
    }
}
