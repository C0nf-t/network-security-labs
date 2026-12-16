# Lab 01: Follow the Packet

**Time:** 45 minutes (Part A 25, Part B 20) · **Cost:** $0 · **Tools:** Wireshark, Cisco Packet Tracer
**Level:** foundation, taught from zero
**Pairs with:** my Prisma Browser lab (private for now). Here you find where a *packet* stops. There you find where a *login* stops. It is the same habit: follow it one hop at a time and find the first place the story breaks.

## The idea in one minute
Sending a packet is like mailing a letter inside a big office.

| Network word | In plain English | In the mail room |
|---|---|---|
| **IP address** (Layer 3) | The final destination. Without NAT, it stays the same the whole way. | The name and city written on the letter |
| **MAC address** (Layer 2) | The next pair of hands. It changes at every router. | The internal envelope: "give this to the person at the next desk" |
| **ARP** (Address Resolution Protocol) | "Who has this IP? Tell me your MAC." | Shouting across the room: "Who's Bob?" |
| **Default gateway** | The way out of your own network | The mail room door |
| **Subnet mask** | Decides "is this person in my room or not?" | The walls of the room |
| **Switch** | Moves frames inside a room, using MACs | The clerk in the room |
| **Router** (or firewall) | Moves packets between rooms, using IPs | The courier between buildings |

**The one rule to remember:** if the destination is in my subnet, I ARP for *it*. If it isn't, I ARP for my *gateway*.

## The setup (fictional)
```
 PC 10.10.10.25/24 ──┐
                     ├─ switch ─ 10.10.10.1 firewall ─ ... ─ server 10.20.20.80
 Printer 10.10.10.40 ┘
```
All captures were taken on the PC, except `05.pcap`, which was taken next to the server, on the far side of a VPN tunnel.

## Part A: six captures (25 min)
Open `captures/01.pcap` first. It's the healthy one, so learn what "good" looks like.

1. Frames 1–4: the PC talks to the printer. Whose MAC did it ask for?
2. Frames 5 onward: the PC talks to the server. Whose MAC did it ask for this time? Why not the server's?
3. Click frame 7. Write down the destination **IP** and the destination **MAC**. Who owns each one?
4. Find the three-way handshake: SYN, SYN-ACK, ACK. It's two people checking the phone line: "Can you hear me?" "Yes, can you hear me?" "Yes."

Now the five broken ones. **Give yourself 3 minutes each.** For each, write three lines:
- **Last thing that worked**
- **First thing that failed**
- **What I'd check next**

| File | The ticket says |
|---|---|
| `02.pcap` | "I can reach the printer but not the server." |
| `03.pcap` | "The site just spins and then times out." |
| `04.pcap` | "The site fails instantly." |
| `05.pcap` | "Ping works over the VPN. The web page hangs forever." |
| `06.pcap` | "The internet drops every few seconds for everyone on my floor." |

<details><summary>Stuck? One hint each</summary>

- `02`: Who is the PC shouting for? Is that person in its room?
- `03`: Count the replies.
- `04`: Compare with `03`. Silence and "go away" are different answers.
- `05`: Which packets get through and which don't? Look at the Length column.
- `06`: Same question, two different answers.
</details>

Useful Wireshark filters:
```
arp
tcp.flags.syn == 1
tcp.flags.reset == 1
tcp.analysis.retransmission
arp.duplicate-address-detected
```

## Part B: build it (20 min, Packet Tracer)
Build two rooms and the door between them: one 2911 router, one 2960 switch, two PCs.

Cable: PC-A to `Fa0/1`, PC-B to `Fa0/2`, router `Gi0/0` to switch `Gi0/1`.

**Switch**
```
enable
configure terminal
vlan 10
 name USERS
vlan 20
 name SERVERS
interface fa0/1
 switchport mode access
 switchport access vlan 10
interface fa0/2
 switchport mode access
 switchport access vlan 20
interface gi0/1
 switchport mode trunk
end
```
**Router**
```
enable
configure terminal
interface gi0/0
 no shutdown
interface gi0/0.10
 encapsulation dot1Q 10
 ip address 10.10.10.1 255.255.255.0
interface gi0/0.20
 encapsulation dot1Q 20
 ip address 10.20.20.1 255.255.255.0
end
```
PC-A: `10.10.10.25 / 255.255.255.0 / gateway 10.10.10.1`
PC-B: `10.20.20.80 / 255.255.255.0 / gateway 10.20.20.1`

1. Ping PC-B from PC-A. The first ping may fail while ARP does its work. Why?
2. On the switch: `show mac address-table`, `show vlan brief`, `show interfaces trunk`.
3. On the router: `show ip route`, `show arp`.
4. **Break it, then explain it out loud:**
   - Put PC-B's port in VLAN 30. What fails, and which command shows it?
   - Remove PC-A's default gateway. Can it still reach anything?
   - On the trunk: `switchport trunk allowed vlan 10`. Who breaks?

**Speed goal:** delete it and rebuild it from memory in under 10 minutes.

## Say it out loud (60 seconds)
"Walk me through what happens when a PC opens a web page on another subnet." Use the mail room if you get stuck, then say it again with the real terms only.

## Reset
`python3 make_captures.py` rebuilds the captures. All data is fictional.
