"""Conservative standalone ns-3 802.11 PCAP ARP inventory.

Parses classic PCAP (DLT 105 IEEE 802.11, or DLT 127 radiotap) and ARP
inside LLC/SNAP. Does not infer PHY loss causes from absence of a frame.
Only frames captured on an ARP sender's own ns-3 interface are counted once
for emitted-air-interface-byte estimates; receiving interfaces are distinct.
"""
from __future__ import annotations
import csv, ipaddress, re, struct
from collections import defaultdict
from pathlib import Path

SNAP=b'\xaa\xaa\x03\x00\x00\x00'
NAME_BY_IFACE = ['RSU']+[f'V{i:03d}' for i in range(1,21)]

def _records(path:Path):
    data=path.read_bytes()
    if len(data)<24:raise ValueError('truncated 802.11 PCAP')
    magic=data[:4]
    endian={'\xd4\xc3\xb2\xa1':'<','\xa1\xb2\xc3\xd4':'>',
            '\x4d\x3c\xb2\xa1':'<','\xa1\xb2\x3c\x4d':'>'}.get(magic.decode('latin1'))
    if endian is None:raise ValueError('unknown classic PCAP format: '+path.name)
    ns=magic in (b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d')
    link=struct.unpack_from(endian+'I',data,20)[0]
    if link not in (105,127):raise ValueError('not an 802.11 PCAP link type')
    off=24
    while off+16<=len(data):
        sec,fraction,included,original=struct.unpack_from(endian+'IIII',data,off)
        off+=16
        if included>10_000_000 or off+included>len(data):
            raise ValueError('truncated PCAP packet')
        body=data[off:off+included];off+=included
        yield sec+fraction/(1e9 if ns else 1e6),body,link,original
    if off!=len(data):raise ValueError('trailing PCAP bytes')

def parse_arp_frames(native:Path)->list[dict]:
    frames=[]
    for pcap in sorted(Path(native).glob('online-80211p-*.pcap')):
        found=re.search(r'online-80211p-(\d+)-\d+\.pcap$',pcap.name)
        if not found:continue
        index=int(found.group(1))
        if index>=len(NAME_BY_IFACE):raise ValueError('unexpected ns-3 node ID in PCAP')
        iface=NAME_BY_IFACE[index]
        own_ip=f'10.93.0.{index+1}'
        for t,frame,link,original in _records(pcap):
            if link==127:
                if len(frame)<4:continue
                radiotap_len=int.from_bytes(frame[2:4],'little')
                if radiotap_len<8 or radiotap_len>=len(frame):continue
                frame=frame[radiotap_len:]
            # Accept only LLC/SNAP with EtherType ARP to avoid accidentally
            # interpreting arbitrary packet bytes as an ARP frame.
            pos=frame.find(SNAP)
            if pos<0 or len(frame)<pos+8+28:continue
            if frame[pos+6:pos+8]!=b'\x08\x06':continue
            arp=frame[pos+8:]
            if arp[:6]!=b'\x00\x01\x08\x00\x06\x04':continue
            opcode=int.from_bytes(arp[6:8],'big')
            if opcode not in (1,2):continue
            source=str(ipaddress.ip_address(arp[14:18]))
            target=str(ipaddress.ip_address(arp[24:28]))
            frames.append(dict(time_s=round(t,9),interface=iface,operation=('request' if opcode==1 else 'reply'),
                sender_ip=source,target_ip=target,
                sender_node=NAME_BY_IFACE[int(source.rsplit('.',1)[1])-1]
                    if source.startswith('10.93.0.') and 1<=int(source.rsplit('.',1)[1])<=21 else 'OTHER',
                target_node=NAME_BY_IFACE[int(target.rsplit('.',1)[1])-1]
                    if target.startswith('10.93.0.') and 1<=int(target.rsplit('.',1)[1])<=21 else 'OTHER',
                local_sender=source==own_ip,pcap_bytes=original))
    return frames

def summarize_arp(frames:list[dict]):
    pairs=defaultdict(lambda:{'requests':[],'responses_to_requester':[]})
    sent_bytes=0;sent_packets=0
    for event in frames:
        if event['local_sender']:
            sent_bytes+=event['pcap_bytes'];sent_packets+=1
        if event['operation']=='request' and event['local_sender']:
            pairs[(event['sender_node'],event['target_node'])]['requests'].append(event['time_s'])
        if event['operation']=='reply' and event['interface']==event['target_node']:
            pairs[(event['target_node'],event['sender_node'])]['responses_to_requester'].append(event['time_s'])
    result=[]
    for (src,dst),e in sorted(pairs.items()):
        attempts=sorted(e['requests']);answers=sorted(e['responses_to_requester'])
        first=attempts[0] if attempts else None
        reply=min((t for t in answers if first is not None and t>=first),default=None)
        result.append(dict(source=src,target=dst,requests=len(attempts),
            retries=max(0,len(attempts)-1),replied=(reply is not None),
            first_request_s=first,first_reply_s=reply,
            resolution_delay_ms=(round((reply-first)*1000,3) if reply is not None else None)))
    return {'pairs':result,'local_arp_captured_frames':sent_packets,
            'local_arp_captured_bytes':sent_bytes,
            'retry_pairs':sum(p['retries']>0 for p in result),
            'retry_request_count':sum(p['retries'] for p in result),
            'unanswered_request_pairs':sum(not p['replied'] for p in result)}

def write_rows(path:Path,rows:list[dict],header:list[str])->None:
    with path.open('w',newline='',encoding='utf8') as f:
        w=csv.DictWriter(f,fieldnames=header,lineterminator='\n')
        w.writeheader();w.writerows(rows)
