from macc_platoon.network import Channel, EventLoop, Network

def test_event_order_and_true_on_air_byte_accounting():
    loop = EventLoop()
    network = Network(loop, 7, Channel(10, 1, 0), Channel(5, 2, 0))
    arrived = []
    network.send(sender="v0", receiver="v1", medium="V2V", kind="TEST",
                 payload={"foo":"bar"}, on_receive=lambda: arrived.append("first"))
    network.send(sender="v1", receiver="v2", medium="V2V", kind="TEST",
                 payload={"foo":"bar"}, on_receive=lambda: arrived.append("second"))
    loop.run()
    assert arrived == ["first","second"]
    assert network.summary()["v2v_bytes"] == 2*len(b'{"foo":"bar"}')
    assert network.summary()["v2v_airtime_ms"] > 0

def test_all_loss_still_counts_transmitted_bytes():
    loop = EventLoop()
    network = Network(loop, 7, Channel(5,1,1), Channel(5,1,1))
    arrived = []
    network.send(sender="v0", receiver="RSU", medium="V2I", kind="TEST",
                 payload={"message":3}, on_receive=lambda: arrived.append(True))
    loop.run()
    assert not arrived
    assert network.summary()["lost_packets"] == 1
    assert network.summary()["total_bytes"] > 0
