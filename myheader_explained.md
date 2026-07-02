# myheader.h 코드 설명

> 네트워크 패킷의 각 계층(Ethernet / IP / TCP) 헤더를 C 구조체로 정의한 헤더 파일이다.  
> `sniff_pcap.c`에서 `#include "myheader.h"`로 불러와 사용한다.

---

## 전체 구조 한눈에 보기

```
패킷 (바이트 덩어리)
┌────────────────────────┐
│  Ethernet Header       │  ← struct ethheader
├────────────────────────┤
│  IP Header             │  ← struct ipheader
├────────────────────────┤
│  TCP Header            │  ← struct tcpheader
├────────────────────────┤
│  Payload (HTTP 등)     │
└────────────────────────┘
```

각 구조체는 이 바이트 덩어리에서 해당 계층의 필드를 이름으로 꺼내 쓸 수 있게 해준다.

---

## 헤더 가드

```c
#ifndef MYHEADER_H
#define MYHEADER_H
...
#endif /* MYHEADER_H */
```

- 같은 헤더 파일이 여러 번 `#include` 되어도 중복 정의 오류가 발생하지 않도록 막아주는 장치이다.
- `#ifndef` : "MYHEADER_H가 아직 정의되지 않았다면" 이라는 조건
- `#define` : 처음 포함될 때 MYHEADER_H를 정의해 두어, 두 번째 include 시 내용을 건너뜀

---

## `#include <netinet/in.h>`

```c
#include <netinet/in.h>
```

- `struct in_addr` 타입을 사용하기 위해 필요한 시스템 헤더이다.
- `struct in_addr`은 IP 주소를 32비트 정수로 저장하는 구조체이다.
- IP 주소를 문자열로 출력할 때 사용하는 `inet_ntoa()` 함수도 이 헤더에서 제공된다.

---

## struct ethheader — Ethernet 헤더 (14바이트, 고정)

```c
struct ethheader {
    u_char  ether_dhost[6];    /* destination host address */
    u_char  ether_shost[6];    /* source host address */
    u_short ether_type;        /* IP? ARP? RARP? etc */
};
```

Ethernet 헤더는 항상 고정 14바이트이다.

| 필드 | 타입 | 크기 | 설명 |
|------|------|------|------|
| `ether_dhost` | `u_char[6]` | 6바이트 | 목적지 MAC 주소 |
| `ether_shost` | `u_char[6]` | 6바이트 | 출발지 MAC 주소 |
| `ether_type`  | `u_short`   | 2바이트 | 상위 프로토콜 종류 |

**`ether_type` 주요 값:**

| 값 | 의미 |
|----|------|
| `0x0800` | IPv4 |
| `0x0806` | ARP  |
| `0x86DD` | IPv6 |

> 이 프로그램에서는 `ether_type == 0x0800` (IPv4)인 패킷만 처리하고 나머지는 무시한다.

**MAC 주소 구조:**

```
ether_shost[0] : ether_shost[1] : ether_shost[2] : ether_shost[3] : ether_shost[4] : ether_shost[5]
     e2        :       37        :       f2        :       16        :       13        :       c1
```

---

## struct ipheader — IP 헤더 (20~60바이트, 가변)

```c
struct ipheader {
    unsigned char      iph_ihl:4,        /* IP header length */
                       iph_ver:4;        /* IP version */
    unsigned char      iph_tos;          /* Type of service */
    unsigned short int iph_len;          /* IP Packet length (data + header) */
    unsigned short int iph_ident;        /* Identification */
    unsigned short int iph_flag:3,       /* Fragmentation flags */
                       iph_offset:13;    /* Flags offset */
    unsigned char      iph_ttl;          /* Time to Live */
    unsigned char      iph_protocol;     /* Protocol type */
    unsigned short int iph_chksum;       /* IP datagram checksum */
    struct  in_addr    iph_sourceip;     /* Source IP address */
    struct  in_addr    iph_destip;       /* Destination IP address */
};
```

| 필드 | 크기 | 설명 |
|------|------|------|
| `iph_ihl` | 4비트 | **IP 헤더 길이** (단위: 4바이트) |
| `iph_ver` | 4비트 | IP 버전 (IPv4이면 4) |
| `iph_tos` | 1바이트 | 서비스 유형 (QoS) |
| `iph_len` | 2바이트 | IP 패킷 전체 길이 (헤더 + 데이터) |
| `iph_ident` | 2바이트 | 식별자 (단편화 재조합에 사용) |
| `iph_flag` | 3비트 | 단편화 플래그 |
| `iph_offset` | 13비트 | 단편화 오프셋 |
| `iph_ttl` | 1바이트 | 패킷 수명 (라우터를 거칠 때마다 1씩 감소) |
| `iph_protocol` | 1바이트 | 상위 프로토콜 종류 |
| `iph_chksum` | 2바이트 | 헤더 오류 검출용 체크섬 |
| `iph_sourceip` | 4바이트 | 출발지 IP 주소 |
| `iph_destip` | 4바이트 | 목적지 IP 주소 |

**`iph_protocol` 주요 값:**

| 값 | 의미 |
|----|------|
| `6` (`IPPROTO_TCP`) | TCP |
| `17` (`IPPROTO_UDP`) | UDP |
| `1` (`IPPROTO_ICMP`) | ICMP |

### 비트 필드 (Bit Field) 란?

```c
unsigned char iph_ihl:4,   /* 하위 4비트 */
              iph_ver:4;   /* 상위 4비트 */
```

- `iph_ihl:4` 는 해당 변수가 4비트만 차지한다는 의미이다.
- 실제 패킷에서 첫 번째 바이트의 하위 4비트 = IHL, 상위 4비트 = Version 이므로 이를 그대로 표현한 것이다.

### IP 헤더 길이 계산

```c
int ip_header_len = ip->iph_ihl * 4;
```

- `iph_ihl`의 단위는 **4바이트(32비트 워드)** 이다.
- 기본값: `iph_ihl = 5` → `5 × 4 = 20바이트`
- IP Options가 있으면 최대 `15 × 4 = 60바이트`
- 이 값을 알아야 IP 헤더 다음에 오는 TCP 헤더의 시작 위치를 정확히 찾을 수 있다.

---

## struct tcpheader — TCP 헤더 (20~60바이트, 가변)

```c
struct tcpheader {
    u_short tcp_sport;               /* source port */
    u_short tcp_dport;               /* destination port */
    u_int   tcp_seq;                 /* sequence number */
    u_int   tcp_ack;                 /* acknowledgement number */
    u_char  tcp_offx2;               /* data offset, rsvd */
#define TH_OFF(th)  (((th)->tcp_offx2 & 0xf0) >> 4)
    u_char  tcp_flags;
#define TH_FIN  0x01
#define TH_SYN  0x02
#define TH_RST  0x04
#define TH_PUSH 0x08
#define TH_ACK  0x10
#define TH_URG  0x20
#define TH_ECE  0x40
#define TH_CWR  0x80
#define TH_FLAGS (TH_FIN|TH_SYN|TH_RST|TH_ACK|TH_URG|TH_ECE|TH_CWR)
    u_short tcp_win;                 /* window */
    u_short tcp_sum;                 /* checksum */
    u_short tcp_urp;                 /* urgent pointer */
};
```

| 필드 | 크기 | 설명 |
|------|------|------|
| `tcp_sport` | 2바이트 | 출발지 포트 번호 |
| `tcp_dport` | 2바이트 | 목적지 포트 번호 |
| `tcp_seq` | 4바이트 | 순서 번호 (데이터 순서 보장) |
| `tcp_ack` | 4바이트 | 확인 응답 번호 |
| `tcp_offx2` | 1바이트 | **TCP 헤더 길이** (상위 4비트) + 예약 비트 (하위 4비트) |
| `tcp_flags` | 1바이트 | 제어 플래그 |
| `tcp_win` | 2바이트 | 수신 윈도우 크기 (흐름 제어) |
| `tcp_sum` | 2바이트 | 체크섬 |
| `tcp_urp` | 2바이트 | 긴급 포인터 |

### TH_OFF 매크로 — TCP 헤더 길이 계산

```c
#define TH_OFF(th)  (((th)->tcp_offx2 & 0xf0) >> 4)
```

`tcp_offx2` 바이트의 구조:

```
[ 7  6  5  4 | 3  2  1  0 ]
  Data Offset  예약 비트
   (상위 4비트)  (하위 4비트)
```

- `& 0xf0` : 상위 4비트만 남기고 나머지를 0으로 만든다 (`0xf0 = 1111 0000`)
- `>> 4` : 오른쪽으로 4비트 이동해서 실제 값을 꺼낸다
- 결과에 `* 4`를 곱하면 실제 TCP 헤더 바이트 수가 된다

**예시:**
```
tcp_offx2 = 0x50  →  0101 0000
& 0xf0            →  0101 0000  (= 0x50)
>> 4              →  0000 0101  (= 5)
× 4               →  20바이트  (기본 TCP 헤더 크기)
```

### TCP 플래그

```c
#define TH_FIN  0x01   // 연결 종료
#define TH_SYN  0x02   // 연결 시작 (3-way handshake)
#define TH_RST  0x04   // 연결 강제 종료
#define TH_PUSH 0x08   // 데이터 즉시 전달
#define TH_ACK  0x10   // 확인 응답
#define TH_URG  0x20   // 긴급 데이터
#define TH_ECE  0x40   // 혼잡 알림
#define TH_CWR  0x80   // 혼잡 윈도우 감소
```

각 플래그는 1비트씩 차지하며, `tcp_flags` 바이트에서 비트 마스킹으로 확인한다.

예: SYN 패킷인지 확인
```c
if (tcp->tcp_flags & TH_SYN) { /* SYN 패킷 */ }
```
