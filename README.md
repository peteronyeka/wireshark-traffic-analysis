# Wireshark Traffic Analysis: From Port Scan to Attempted Exploit

![Wireshark](https://img.shields.io/badge/Wireshark-5.0.1-1679A7?style=flat&logo=wireshark&logoColor=white)
![Focus](https://img.shields.io/badge/Focus-Network_Forensics-blue?style=flat)
![CVE](https://img.shields.io/badge/CVE--2013--0156-Attempted_exploit-red?style=flat)

**Author:** Peter Nnenyelike  
**Tools:** Wireshark 5.0.1 on a Windows 10 virtual machine  
**Data:** `new_ex.pcap`, a practice capture recorded on 3 December 2013  
**Type:** Guided university lab, MSc Cybersecurity, University of Hertfordshire

**[View as a web page](https://peteronyeka.github.io/wireshark-traffic-analysis/)** | **[Read the full report as a PDF](wireshark-traffic-analysis-report.pdf)**

## Summary

I analysed a capture of 21,206 packets to find out which computer was being targeted, by whom, and whether the attack worked.

One outside address, `146.90.197.173`, scanned the ports of a web server, `192.168.1.200`. It then scanned the website with Nikto and sent a large number of automated exploit requests. One of these was a Ruby on Rails exploit matching **CVE-2013-0156**. I assessed it as **an attempted exploit with no evidence of success**.

| Question | Answer |
| --- | --- |
| Target | 192.168.1.200, a web server running Apache 1.3.37 and PHP 4.4.4 |
| Main source of the attack | 146.90.197.173, in 20,489 of 21,206 packets |
| Open ports found, besides 80 | 22, 5801, 5802, 5901, 5902 |
| Scanning tool | Nikto 2.1.5 |
| Vulnerability targeted | CVE-2013-0156, Ruby on Rails |
| Result | No evidence of success |

## Timeline

All times are UTC on 3 December 2013.

| Time | Packet | Event |
| --- | --- | --- |
| 20:21:49 | 1 | Recording begins |
| 20:23:50 | 106 | 146.90.197.173 starts trying ports |
| 20:58:13 | 1017 | A different address, 60.28.27.14, checks SSH and leaves |
| 21:00:51 | 1030 | Nikto website scan starts |
| 21:08:25 | 2033 | Nikto tries to upload a test file and is refused |
| 21:10:00 | 3586 | Last Nikto request |
| 21:28:36 | 3818 | Automated exploit requests start |
| 21:40:49 | | Busiest minute begins: 6,514 packets |
| 21:40:58 | 14318 | Rails exploit in stream 1129, refused with status 405 |
| 21:55:13 | 21179 | Last request with the same false user agent |

## 1. Setting up

**Why:** recording the tool version lets someone else repeat the work.

I used Wireshark 5.0.1 in a Windows 10 virtual machine and opened the capture with **File > Open**.

![Wireshark version 5.0.1](screenshots/00-wireshark-version.png)

![The capture opened, showing 21,206 packets](screenshots/01-capture-opened.png)

## 2. Finding the target

**Why:** a capture contains many devices. I needed to know which one mattered before looking at details.

**How:** I opened **Statistics > Endpoints** and sorted by packets. `192.168.1.200` came first with 20,658 packets, or 97.4% of the recording. The list held 20 addresses. Four were special addresses, such as broadcast, so 16 were real devices.

![All endpoints, sorted by packets](screenshots/10-endpoints-all.png)

I then filtered for that computer:

```
ip.host == 192.168.1.200
```

![Filter for one computer, 20,658 packets](screenshots/02-filter-host.png)

### Sent and received traffic

`ip.src` means the sender and `ip.dst` means the receiver. The two results add up to the total: 8,816 + 11,842 = 20,658. This showed me that `ip.host` covers both directions.

![Packets sent by the computer, 8,816](screenshots/06-filter-source.png)

![Packets received by the computer, 11,842](screenshots/07-filter-destination.png)

### Is it a web server?

**How:** I combined an address with port 80, then changed the direction.

| Filter | Meaning | Packets |
| --- | --- | --- |
| `ip.host == 192.168.1.200 && tcp.port == 80` | Web traffic both ways | 19,783 |
| `ip.src == 192.168.1.200 && tcp.dstport == 80` | It visits other websites | 32 |
| `ip.dst == 192.168.1.200 && tcp.dstport == 80` | Others visit its website | 11,357 |

It received far more web requests than it made, so it was acting as a web server.

![Web traffic in both directions](screenshots/03-filter-host-and-port80.png)

![Web traffic to other sites, 32 packets](screenshots/04-outgoing-web-traffic.png)

![Web traffic arriving at the server, 11,357 packets](screenshots/05-incoming-web-traffic.png)

The 32 outgoing packets were a short visit to Google. Two connections went to 173.194.41.87, and both closed normally.

## 3. Looking at the rest of the network

**Why:** hiding the busiest computer makes quiet devices visible.

```
!(ip.addr == 192.168.1.200) && ip.addr == 192.168.1.82
```

This showed a Windows computer called **OLGA-HP** in a group called **UOD**. A "Registration" message is a computer announcing its own name. A "Name query" is a computer looking for something else. I found no sign that it was involved in the attack.

![OLGA-HP registering its name](screenshots/11-olga-hp-names.png)

![OLGA-HP looking for other names](screenshots/12-olga-hp-name-queries.png)

## 4. Detecting the port scan

**Why:** a SYN packet is a request to connect. Requests to many different ports suggest someone is looking for a way in.

```
not tcp.port == 80 and tcp.flags == 0x0002
```

The filter hides web traffic and keeps packets with only the SYN flag set. It showed 112 packets: 105 from 146.90.197.173, 6 from 207.106.176.186 and 1 from 60.28.27.14.

![112 connection requests to ports other than 80](screenshots/13-syn-not-port80.png)

### Closed ports

A closed port answers with RST, ACK.

```
tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq == 1
```

There were 77 rejections from 53 separate attempts. Of these, 71 went to 146.90.197.173, which tried ports for FTP, Telnet, email and VNC. The other 6 went to 207.106.176.186, which tried only VNC.

![77 rejected connections](screenshots/08-rejected-connections.png)

![The addresses involved in the rejections](screenshots/09-endpoints-rejected-only.png)

### Open ports

An open port answers with SYN, ACK.

```
tcp.flags.syn == 1 and tcp.flags.ack == 1 and !(tcp.port == 80)
```

The open ports were **22** (SSH), **5801 and 5802** (VNC through a browser) and **5901 and 5902** (VNC remote desktop).

![Open ports other than 80](screenshots/14-open-ports-not-80.png)

![Every accepted connection, 1,711 packets](screenshots/15-all-accepted-connections.png)

![Accepted connections on SSH, 27 packets](screenshots/16-ssh-accepted.png)

### An incomplete connection

60.28.27.14 tried SSH in packet 1017. The connection was not completed:

| Packet | Flag | Meaning |
| --- | --- | --- |
| 1017 | SYN | The visitor asks to connect |
| 1018 | SYN, ACK | The server says port 22 is open |
| 1019 | RST | The visitor leaves without finishing |

A normal connection needs an ACK as the third step. This pattern fits a half-open scan, which checks whether a port is open without connecting fully.

![The incomplete SSH connection](screenshots/17-incomplete-ssh-handshake.png)

![Packet 1017 with only the SYN flag set](screenshots/18-packet-1017-syn-details.png)

## 5. Conversations

**Why:** this shows which pairs of computers exchanged the most data.

146.90.197.173 and 192.168.1.200 exchanged 20,489 packets over 5,483 seconds, about 91 minutes.

![Conversations between pairs of computers](screenshots/19-conversations-ipv4.png)

I then opened the TCP tab and sorted by bytes sent from A to B. The top connection, stream 1129, sent 46 kB and received only 3 kB. Normal browsing is the opposite, so I looked inside it.

![TCP connections sorted by data sent](screenshots/20-conversations-tcp.png)

## 6. The attempted exploit: CVE-2013-0156

**Finding:** an attempted exploit with no evidence of success.

**How I found it:** I selected stream 1129 and pressed **Follow Stream** to read the whole conversation.

**The vulnerability:** Ruby on Rails is a toolkit for building websites. Affected versions could be tricked into reading part of an XML request as YAML, another data format. An attacker could use this to run their own code on the server.

**What I saw in the request:**

- A `POST` of 43,666 bytes, made up mostly of random names
- A user agent claiming to be Internet Explorer 6 on Windows XP
- A hidden section marked `type='yaml'` containing `eval`, which means "run this as code"

When decoded, the hidden code would have opened a backdoor on port 10637.

![The start of the exploit request](screenshots/21-exploit-request-start.png)

![The hidden code and the server's 405 reply](screenshots/22-exploit-request-end-and-reply.png)

**Why I assessed it as unsuccessful:**

- The server replied `405 Method Not Allowed`. All eight requests of this type got the same reply.
- The server reported Apache and PHP, with no sign of Rails.
- No packet in the capture used port 10637.

## 7. Identifying the scanner

**What:** a user agent is the name a program gives itself when it contacts a website. It can be faked, so it is a clue and not proof.

`http.user_agent` showed 2,460 packets. I then searched for Nikto, a tool that checks websites for known weaknesses:

```
http.user_agent contains "Nikto"
```

This showed 898 requests, all from 146.90.197.173. Many asked for files that could not exist, about ten times a second. That speed points to a tool and not a person.

![All packets with a user agent](screenshots/23-user-agents-all.png)

![898 Nikto requests](screenshots/24-user-agent-nikto.png)

### The upload attempt

Packet 2033 gave the exact version, **Nikto 2.1.5**. It used `PUT` to try to save a test file on the server.

![Nikto 2.1.5 in the user agent](screenshots/25-nikto-put-user-agent.png)

Packet 2034 is the reply: `405 Method Not Allowed`. The upload was refused. The same reply also revealed the server's software versions, which helps an attacker.

![The server refusing the upload](screenshots/26-put-refused-405.png)

## 8. Seeing the whole attack

**Why:** a graph shows patterns that are hard to see in a list.

The traffic was quiet and then rose in bursts. The Nikto scan peaked at about 2,820 seconds. The automated exploits began at about 4,007 seconds and reached 6,514 packets in one minute, at about 4,740 seconds. This is consistent with automated tools.

![Packets per minute](screenshots/27-io-graph.png)

TCP made up 97.2% of packets and UDP 0.9%. A few VNC packets confirmed that the remote desktop service was answering outsiders.

![Share of each protocol](screenshots/28-protocol-hierarchy.png)

## Mitigations

### For CVE-2013-0156

| Action | Why |
| --- | --- |
| Update Rails to at least 3.2.11, 3.1.10, 3.0.19 or 2.3.15 | These versions contain the fix |
| If updating is not possible, turn off YAML and Symbol conversion in the XML parser | Removes the feature being attacked |

### For this server

This server showed no sign of using Rails. These actions address the weaknesses I saw.

| Action | Why |
| --- | --- |
| Replace Apache 1.3.37 and PHP 4.4.4 | Both are very old and no longer supported |
| Hide software versions in replies | Gives attackers less information |
| Limit SSH and VNC to a VPN or trusted addresses | Both were reachable from the internet |
| Block unexpected inbound ports | A backdoor port could not be reached |
| Add a web application firewall | Can block known exploit requests |
| Alert on port scans and bursts of 404 errors | The scan came over an hour before the first exploit request |

## Limits of this analysis

- I examined the Rails exploit in detail. I did not examine every other automated exploit request.
- SSH traffic is encrypted, so I could not tell whether any login succeeded.
- A capture shows network activity only. Checking the server's own logs would be the next step.
- An IP address identifies a connection, not a person.

## What I learned

- Packets are not connections. One connection can contain many packets.
- A missing packet may only be hidden by the filter.
- `ip.host` and `ip.addr` match both directions, while `ip.src` and `ip.dst` match one.
- An attack attempt is not proof of a compromise. The reply matters as much as the request.

## References

- [CERT/CC VU#380039: Ruby on Rails Action Pack](https://kb.cert.org/vuls/id/380039)
- [NVD: CVE-2013-0156](https://nvd.nist.gov/vuln/detail/CVE-2013-0156)
- [Ruby on Rails security advisory](https://seclists.org/oss-sec/2013/q1/44)

*The capture file is not included in this repository. This was a guided practice exercise, not a live incident.*

## About the author

**Peter Nnenyelike** · MSc Cybersecurity (in progress, on track for Distinction) · MSc Computer Science · BSc Computer Science

[![Portfolio](https://img.shields.io/badge/Portfolio-peterstech.net-0A66C2?style=for-the-badge&logo=googlechrome&logoColor=white)](https://peterstech.net)
[![GitHub](https://img.shields.io/badge/GitHub-peteronyeka-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/peteronyeka)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Peter_Nnenyelike-0A66C2?style=for-the-badge)](https://www.linkedin.com/in/peter-nnenyelike-4061361a8/)
[![Email](https://img.shields.io/badge/Email-petersangel90%40gmail.com-D14836?style=for-the-badge&logo=gmail&logoColor=white)](mailto:petersangel90@gmail.com)

### Certifications

**CompTIA**

[![CompTIA CySA+](https://img.shields.io/badge/CompTIA-CySA%2B-C8202F?style=for-the-badge)](https://www.credly.com/badges/72b887a5-c982-4db0-a0ef-b8b1fc4d6b34)
[![CompTIA Security+](https://img.shields.io/badge/CompTIA-Security%2B-C8202F?style=for-the-badge)](https://www.credly.com/badges/6d7ed162-2771-4b3c-9045-5e52d06c084a)
[![CompTIA Network+](https://img.shields.io/badge/CompTIA-Network%2B-C8202F?style=for-the-badge)](https://www.credly.com/badges/f4c164d8-d76d-4258-a602-8d4b49615e25)
[![CompTIA A+](https://img.shields.io/badge/CompTIA-A%2B-C8202F?style=for-the-badge)](https://www.credly.com/badges/28e81fbd-8d5a-43a0-b270-9008906f215e)

**CompTIA stackable certifications**

[![CompTIA CSAP](https://img.shields.io/badge/CSAP-Security_Analytics_Professional-58595B?style=for-the-badge)](https://www.credly.com/badges/b7cec15b-e37f-4d3d-8a11-f171643cd1be)
[![CompTIA CSIS](https://img.shields.io/badge/CSIS-Secure_Infrastructure_Specialist-58595B?style=for-the-badge)](https://www.credly.com/badges/19bfb906-5118-43f9-a079-0f573af7f70b)
[![CompTIA CIOS](https://img.shields.io/badge/CIOS-IT_Operations_Specialist-58595B?style=for-the-badge)](https://www.credly.com/badges/f50c8f8a-e9f2-401a-807d-56f7c6ef1e92)

**Google**

[![Google Cybersecurity Professional Certificate](https://img.shields.io/badge/Google-Cybersecurity_Professional_Certificate-4285F4?style=for-the-badge&logo=google&logoColor=white)](https://www.credly.com/badges/631779fd-2787-42aa-a5d5-505cfe86977e)

**Cisco Networking Academy**

[![Cisco Introduction to Cybersecurity](https://img.shields.io/badge/Cisco-Introduction_to_Cybersecurity-1BA0D7?style=for-the-badge&logo=cisco&logoColor=white)](https://www.credly.com/badges/f28d4b78-66fb-4dda-9051-8826fe94e48b)
[![Cisco Networking Devices and Initial Configuration](https://img.shields.io/badge/Cisco-Networking_Devices_and_Initial_Configuration-1BA0D7?style=for-the-badge&logo=cisco&logoColor=white)](https://www.credly.com/badges/4eb4ef3c-4a59-4d22-b002-597666e4ab68)

*Click any badge to verify it on Credly.*
