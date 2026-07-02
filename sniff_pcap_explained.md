# sniff_pcap.c 코드 설명

> libpcap API를 사용해 네트워크 인터페이스에서 TCP 패킷을 캡처하고,  
> Ethernet / IP / TCP 헤더 정보와 HTTP 메시지를 출력하는 프로그램이다.a

---

## 전체 흐름

```
main()
 ├─ 1. pcap_open_live()   → NIC를 열어 패킷 캡처 준비
 ├─ 2. pcap_compile()     → BPF 필터 "tcp" 컴파일
 ├─ 3. pcap_setfilter()   → 필터 적용 (TCP 이외 패킷은 커널에서 차단)
 └─ 4. pcap_loop()        → 패킷이 올 때마다 got_packet() 자동 호출
                                └─ got_packet()
                                    ├─ Ethernet 헤더 파싱
                                    ├─ IP 헤더 파싱
                                    ├─ TCP 헤더 파싱
                                    ├─ HTTP 페이로드 위치 계산
                                    └─ 출력
```

---



## 실행 순서 상세 (코드가 실제로 돌아가는 순서)

```
프로그램 시작
     │
     ▼
① main() 시작
     │  handle, errbuf, fp, filter_exp, net 변수 선언
     │
     ▼
② pcap_open_live("enp0s1", ...)
     │  NIC를 열어서 캡처 준비
     │  실패하면 에러 메시지 출력 후 종료
     │  성공하면 handle에 NIC 제어권 저장
     │
     ▼
③ pcap_compile(handle, &fp, "tcp", ...)
     │  문자열 "tcp" → BPF 바이트코드로 번역
     │  번역 결과는 fp에 저장됨
     │
     ▼
④ pcap_setfilter(handle, &fp)
     │  번역된 필터를 NIC에 장착
     │  이후 TCP가 아닌 패킷(UDP, ICMP 등)은 커널에서 차단됨
     │  실패하면 에러 메시지 출력 후 종료
     │
     ▼
⑤ pcap_loop(handle, -1, got_packet, NULL)
     │  무한 루프 시작 (Ctrl-C 전까지)
     │  TCP 패킷이 오면 got_packet() 자동 호출
     │
     └──▶ got_packet() 호출 (패킷마다 반복)
               │
               ▼
          ⑤-1. Ethernet 헤더 파싱
               │  packet 포인터를 ethheader 구조체로 해석
               │  ether_type != 0x0800(IPv4)이면 무시하고 종료
               │
               ▼
          ⑤-2. IP 헤더 파싱
               │  packet + 14 위치에서 ipheader 구조체로 해석
               │  ip_header_len = iph_ihl * 4 계산
               │  iph_protocol != TCP(6)이면 무시하고 종료
               │
               ▼
          ⑤-3. TCP 헤더 파싱
               │  packet + 14 + ip_header_len 위치에서 tcpheader 구조체로 해석
               │  tcp_header_len = TH_OFF(tcp) * 4 계산
               │
               ▼
          ⑤-4. HTTP 페이로드 위치 계산
               │  payload = packet + 14 + ip_header_len + tcp_header_len
               │  payload_len = 전체길이 - 14 - ip_header_len - tcp_header_len
               │
               ▼
          ⑤-5. 출력
               │  print_mac()      → Src/Dst MAC 출력
               │  inet_ntoa()      → Src/Dst IP 출력
               │  ntohs()          → Src/Dst Port 출력
               └─ print_http_message() → HTTP이면 내용 출력, 아니면 무시
     │
     ▼ (Ctrl-C 입력 시)
⑥ pcap_close(handle)
     NIC 핸들 반환, 메모리 해제, 프로그램 종료
```

> `print_mac()` 과 `print_http_message()` 는 직접 실행되는 함수가 아니라,
> `got_packet()` 안에서 **호출되는 헬퍼 함수**다.
> libpcap 함수들(`pcap_open_live` 등)의 실제 구현은 소스 코드 안에 없고,
> 컴파일 시 `-lpcap` 옵션으로 연결되는 **libpcap 라이브러리 바이너리** 안에 있다.

---



## 헤더 파일 및 상수 정의

```c
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <pcap.h>
#include <arpa/inet.h>

#include "myheader.h"

#define SIZE_ETHERNET 14
```


| 헤더 / 상수            | 역할                                                           |
| ------------------ | ------------------------------------------------------------ |
| `stdlib.h`         | `exit()`, `EXIT_FAILURE` 등                                   |
| `stdio.h`          | `printf()`, `putchar()` 등 출력 함수                              |
| `string.h`         | `memcmp()`, `strlen()` — HTTP 판별에 사용                         |
| `pcap.h`           | libpcap API 전체 (`pcap_open_live`, `pcap_loop` 등)             |
| `arpa/inet.h`      | `ntohs()`, `inet_ntoa()` — 네트워크 바이트 순서 변환                    |
| `myheader.h`       | `struct ethheader`, `struct ipheader`, `struct tcpheader` 정의 |
| `SIZE_ETHERNET 14` | Ethernet 헤더는 항상 14바이트 고정이므로 상수로 정의                           |


---



## print_mac() — MAC 주소 출력 함수

```c
void print_mac(const char *label, const u_char *mac)
{
    printf("  %s %02x:%02x:%02x:%02x:%02x:%02x\n", label,
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}
```

- MAC 주소는 6바이트 배열로 저장된다.
- `%02x` : 16진수로 출력하되, 1자리면 앞에 0을 붙여 항상 2자리로 표시한다.
- `:` 로 구분해 `e2:37:f2:16:13:c1` 형식으로 출력한다.
- `label` 매개변수로 `"Src MAC:"` 또는 `"Dst MAC:"` 을 받아 재사용 가능하게 만들었다.

**출력 예시:**

```
  Src MAC: e2:37:f2:16:13:c1
  Dst MAC: 52:a6:d8:0c:5b:64
```

---



## print_http_message() — HTTP 메시지 출력 함수

```c
void print_http_message(const u_char *payload, int payload_len)
{
    if (payload_len <= 0) return;

    const char *tokens[] = { "GET ", "POST ", "PUT ", "DELETE ",
                              "HEAD ", "OPTIONS ", "PATCH ", "HTTP/" };
    int is_http = 0;
    int i;
    for (i = 0; i < (int)(sizeof(tokens) / sizeof(tokens[0])); i++) {
        int tlen = (int)strlen(tokens[i]);
        if (payload_len >= tlen && memcmp(payload, tokens[i], tlen) == 0) {
            is_http = 1;
            break;
        }
    }
    if (!is_http) return;

    printf("\n[HTTP Message]\n");

    int print_len = (payload_len > 2048) ? 2048 : payload_len;
    for (i = 0; i < print_len; i++) {
        u_char c = payload[i];
        if (c == '\r' || c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7f))
            putchar(c);
        else
            putchar('.');
    }
    if (payload_len > 2048)
        printf("\n  ... (%d bytes truncated)\n", payload_len - 2048);
    putchar('\n');
}
```



### ① 페이로드가 없으면 즉시 종료

```c
if (payload_len <= 0) return;
```

- TCP SYN, ACK 등 페이로드가 없는 제어 패킷은 여기서 걸러진다.



### ② HTTP 판별

```c
const char *tokens[] = { "GET ", "POST ", "PUT ", "DELETE ",
                          "HEAD ", "OPTIONS ", "PATCH ", "HTTP/" };
```

- HTTP 요청은 `GET` , `POST`  등의 메서드로 시작한다.
- HTTP 응답은 `HTTP/` 로 시작한다.
- `memcmp()` 로 페이로드 맨 앞 바이트와 비교해 HTTP 여부를 판별한다.

```c
if (payload_len >= tlen && memcmp(payload, tokens[i], tlen) == 0) {
```

- `memcmp()` : 두 메모리 블록을 바이트 단위로 비교 (같으면 0 반환)
- 페이로드 길이가 토큰 길이보다 짧으면 비교 자체를 건너뛴다.

> HTTPS(TLS) 트래픽은 암호화되어 있어 `GET` 같은 문자열이 없으므로 이 단계에서 자동으로 걸러진다.



### ③ 출력 — 비출력 문자 처리

```c
if (c == '\r' || c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7f))
    putchar(c);
else
    putchar('.');
```

- `\r`, `\n`, `\t` : HTTP 헤더의 줄바꿈 문자이므로 그대로 출력한다.
- `0x20 ~ 0x7e` : 일반 출력 가능한 ASCII 문자 범위이다.
- 그 외 바이너리 바이트는 `.` 으로 대체해 터미널이 깨지지 않게 한다.



### ④ 최대 2048바이트 제한

```c
int print_len = (payload_len > 2048) ? 2048 : payload_len;
```

- HTTP Body가 매우 길 경우 터미널 출력이 너무 길어지는 것을 방지한다.
- 2048바이트를 초과하면 나머지는 잘린 바이트 수를 표시하고 생략한다.

---



## got_packet() — 패킷 콜백 함수

`pcap_loop()`에 등록되어, 패킷이 캡처될 때마다 자동으로 호출된다.

```c
void got_packet(u_char *args, const struct pcap_pkthdr *header,
                              const u_char *packet)
```


| 매개변수     | 설명                                 |
| -------- | ---------------------------------- |
| `args`   | 사용자 데이터 (이 프로그램에서는 사용 안 함)         |
| `header` | 캡처 메타정보 (`caplen`: 실제 캡처된 바이트 수 등) |
| `packet` | 캡처된 패킷의 원시 바이트 포인터                 |




### ① Ethernet 헤더 파싱

```c
if (header->caplen < SIZE_ETHERNET) return;
struct ethheader *eth = (struct ethheader *)packet;

if (ntohs(eth->ether_type) != 0x0800) return;
```

- `packet` 포인터를 `struct ethheader *` 로 캐스팅해서 구조체 필드로 바이트를 읽는다.
- `ntohs()` : 네트워크 바이트 순서(빅 엔디안) → 호스트 바이트 순서로 변환한다.
  - 네트워크는 빅 엔디안, x86 PC는 리틀 엔디안이므로 변환이 필요하다.
- `ether_type != 0x0800` 이면 ARP 등 IPv4가 아닌 패킷이므로 무시한다.



### ② IP 헤더 파싱

```c
struct ipheader *ip = (struct ipheader *)(packet + SIZE_ETHERNET);
int ip_header_len = ip->iph_ihl * 4;
if (ip_header_len < 20) return;

if (ip->iph_protocol != IPPROTO_TCP) return;
```

- Ethernet 헤더(14바이트) 뒤에서 IP 헤더가 시작된다.
- `iph_ihl * 4` 로 IP 헤더의 실제 바이트 수를 계산한다.
  - IP Options(추가 옵션 필드)가 있을 때 헤더가 20바이트보다 길어질 수 있기 때문이다.
  - 이 값을 알아야 다음 TCP 헤더의 시작 위치를 정확히 찾을 수 있다.
- `IPPROTO_TCP (= 6)` 가 아니면 UDP, ICMP 등이므로 무시한다.



### ③ TCP 헤더 파싱

```c
struct tcpheader *tcp = (struct tcpheader *)
                        (packet + SIZE_ETHERNET + ip_header_len);
int tcp_header_len = TH_OFF(tcp) * 4;
if (tcp_header_len < 20) return;
```

- IP 헤더 끝난 자리 = `packet + SIZE_ETHERNET + ip_header_len` 에서 TCP 헤더가 시작된다.
- `TH_OFF(tcp)` : `tcp_offx2` 바이트의 상위 4비트를 꺼낸다.
  - `& 0xf0` → 상위 4비트만 남김
  - `>> 4` → 값을 이동해 실제 숫자로 변환
  - `* 4` → 바이트 수로 변환
- TCP Options(SACK, Timestamp 등)가 있으면 헤더가 20바이트보다 길어질 수 있다.



### ④ HTTP 페이로드 위치 계산

```c
const u_char *payload = packet + SIZE_ETHERNET + ip_header_len + tcp_header_len;
int payload_len = (int)header->caplen
                  - SIZE_ETHERNET - ip_header_len - tcp_header_len;
```

패킷 버퍼에서의 위치:

```
packet[0]
│◄── 14 ──►│◄── ip_header_len ──►│◄── tcp_header_len ──►│◄── payload ──►│
  Ethernet        IP Header             TCP Header           HTTP Message
```

- 세 헤더의 길이를 모두 더한 위치가 페이로드(HTTP 메시지)의 시작점이다.
- `payload_len` 은 전체 캡처 길이에서 세 헤더 길이를 빼서 구한다.



### ⑤ 출력

```c
printf("[Ethernet Header]\n");
print_mac("Src MAC:", eth->ether_shost);
print_mac("Dst MAC:", eth->ether_dhost);

printf("[IP Header]\n");
printf("  Src IP: %s\n", inet_ntoa(ip->iph_sourceip));
printf("  Dst IP: %s\n", inet_ntoa(ip->iph_destip));

printf("[TCP Header]\n");
printf("  Src Port: %u\n", ntohs(tcp->tcp_sport));
printf("  Dst Port: %u\n", ntohs(tcp->tcp_dport));

print_http_message(payload, payload_len);
```

- `inet_ntoa()` : `struct in_addr` (32비트 정수 IP) → `"192.168.64.16"` 형식 문자열로 변환
- `ntohs()` : 포트 번호도 네트워크 바이트 순서로 저장되므로 변환 필요

---



## main() — 프로그램 진입점



### Step 1. NIC 열기

```c
pcap_t *handle;
char errbuf[PCAP_ERRBUF_SIZE];

handle = pcap_open_live("enp0s1", BUFSIZ, 1, 1000, errbuf);
if (handle == NULL) {
    fprintf(stderr, "pcap_open_live: %s\n", errbuf);
    return EXIT_FAILURE;
}
```

`pcap_open_live()` 인자 설명:


| 인자  | 값          | 의미                                 |
| --- | ---------- | ---------------------------------- |
| 1번  | `"enp0s1"` | 캡처할 NIC 이름                         |
| 2번  | `BUFSIZ`   | 패킷 1개당 최대 캡처 바이트 수                 |
| 3번  | `1`        | promiscuous 모드 ON (내 것이 아닌 패킷도 캡처) |
| 4번  | `1000`     | 읽기 타임아웃 (1000ms)                   |
| 5번  | `errbuf`   | 에러 발생 시 메시지를 담을 버퍼                 |


- `promiscuous 모드` : 일반적으로 NIC는 자신의 MAC 주소로 온 패킷만 수신하지만, 이 모드를 켜면 네트워크를 지나는 모든 패킷을 캡처할 수 있다.



### Step 2. BPF 필터 적용

```c
struct bpf_program fp;
char filter_exp[] = "tcp";
bpf_u_int32 net = 0;

pcap_compile(handle, &fp, filter_exp, 0, net);
if (pcap_setfilter(handle, &fp) != 0) {
    pcap_perror(handle, "Error:");
    exit(EXIT_FAILURE);
}
```

- `BPF(Berkeley Packet Filter)` : 커널 수준에서 패킷을 필터링하는 기술이다.
- `pcap_compile()` : 문자열 `"tcp"` 를 커널이 이해하는 BPF 바이트코드로 컴파일한다.
- `pcap_setfilter()` : 컴파일된 필터를 NIC에 설치한다.
- 필터가 적용되면 TCP가 아닌 패킷(UDP, ICMP 등)은 커널에서 이미 차단되어 `got_packet()`까지 올라오지 않는다. 이는 불필요한 처리를 줄여 성능을 높인다.



### Step 3. 캡처 루프

```c
printf("Capturing TCP packets on enp0s1... (Ctrl-C to stop)\n\n");
pcap_loop(handle, -1, got_packet, NULL);

pcap_close(handle);
```

- `pcap_loop(handle, -1, got_packet, NULL)`
  - `-1` : 무한 반복 (Ctrl-C를 누를 때까지 계속 캡처)
  - `got_packet` : 패킷이 캡처될 때마다 호출할 콜백 함수
  - `NULL` : 콜백에 전달할 사용자 데이터 (사용 안 함)
- `pcap_close()` : 캡처 종료 후 NIC 핸들 반환 (메모리 해제)

---



## 빌드 및 실행

```bash
# 빌드
gcc -Wall -Wextra -o sniff_pcap sniff_pcap.c -lpcap

# 실행 (root 권한 필요)
sudo ./sniff_pcap

# HTTP 테스트 (다른 터미널에서)
curl -4 http://info.cern.ch
```



## 출력 예시

```
=================================================
[Ethernet Header]
  Src MAC: e2:37:f2:16:13:c1
  Dst MAC: 52:a6:d8:0c:5b:64
[IP Header]
  Src IP: 192.168.64.16
  Dst IP: 34.223.124.45
[TCP Header]
  Src Port: 33404
  Dst Port: 80

[HTTP Message]
GET / HTTP/1.1
Host: neverssl.com
User-Agent: curl/8.5.0
Accept: */*
```

