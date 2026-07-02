#include <stdlib.h> //표준 유틸리티 함수
#include <stdio.h> // 표준 입출력
#include <string.h> // 문자열 처리
#include <pcap.h> // 네트워크 패킷 캡처
#include <arpa/inet.h> // IP 주소 변환

#include "myheader.h" // 내가 만든 헤더 파일

#define SIZE_ETHERNET 14   /* Ethernet header is always 14 bytes */

/* ── Helper: MAC 주소 출력 ── */
void print_mac(const char *label, const u_char *mac)
{
    printf("  %s %02x:%02x:%02x:%02x:%02x:%02x\n", label,
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* ── Helper: HTTP 메시지 출력 ── */
void print_http_message(const u_char *payload, int payload_len)
{
    if (payload_len <= 0) return; // 페이로드 길이가 0이면 종료

    /* 페이로드 시작이 HTTP 요청/응답 토큰인지 확인 */
    const char *tokens[] = { "GET ", "POST ", "PUT ", "DELETE ",
                              "HEAD ", "OPTIONS ", "PATCH ", "HTTP/" }; 
    int is_http = 0; // HTTP 요청/응답 토큰 여부
    int i;
    for (i = 0; i < (int)(sizeof(tokens) / sizeof(tokens[0])); i++) { // tokens 배열의 길이만큼 반복
        int tlen = (int)strlen(tokens[i]); // tokens[i]의 길이
        if (payload_len >= tlen && memcmp(payload, tokens[i], tlen) == 0) { // payload와 tokens[i]가 같으면
            is_http = 1; // HTTP 요청/응답 토큰 여부를 1로 설정
            break;
        }
    }
    if (!is_http) return; // HTTP 요청/응답 토큰이 아니면 종료

    printf("\n[HTTP Message]\n");

    /* 최대 2048바이트 출력, 비출력 문자는 '.'으로 대체 */
    int print_len = (payload_len > 2048) ? 2048 : payload_len; // payload_len이 2048보다 크면 2048, 작으면 payload_len
    for (i = 0; i < print_len; i++) { 
        u_char c = payload[i];
        if (c == '\r' || c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7f)) // c가 줄바꿈, 탭, 출력 가능한 문자면 출력
            putchar(c); 
        else // 출력 불가능한 문자면 '.'으로 대체
            putchar('.');
    }
    if (payload_len > 2048)
        printf("\n  ... (%d bytes truncated)\n", payload_len - 2048);
    putchar('\n');
}

/* ── 패킷 콜백 함수 ── */
void got_packet(u_char *args, const struct pcap_pkthdr *header,
                              const u_char *packet)
{
    (void)args;

    /* Ethernet 헤더 파싱 */
    if (header->caplen < SIZE_ETHERNET) return;
    struct ethheader *eth = (struct ethheader *)packet;

    /* IPv4(0x0800)가 아니면 무시 */
    if (ntohs(eth->ether_type) != 0x0800) return;

    /* IP 헤더 파싱 */
    struct ipheader *ip = (struct ipheader *)(packet + SIZE_ETHERNET);
    int ip_header_len = ip->iph_ihl * 4;   /* iph_ihl: 단위 4바이트 */
    if (ip_header_len < 20) return;

    /* TCP가 아니면 무시 (UDP 등 제외) */
    if (ip->iph_protocol != IPPROTO_TCP) return;

    /* TCP 헤더 파싱 */
    struct tcpheader *tcp = (struct tcpheader *)
                            (packet + SIZE_ETHERNET + ip_header_len);
    int tcp_header_len = TH_OFF(tcp) * 4;  /* TH_OFF: 상위 4비트, 단위 4바이트 */
    if (tcp_header_len < 20) return;

    /* HTTP 페이로드 위치 계산 */
    const u_char *payload = packet + SIZE_ETHERNET + ip_header_len + tcp_header_len;
    int payload_len = (int)header->caplen
                      - SIZE_ETHERNET - ip_header_len - tcp_header_len;

    /* 출력 */
    printf("=================================================\n");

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
}

/* ── main ── */
int main()
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "tcp";
    bpf_u_int32 net = 0;

    /* Step 1: NIC 열기 (promiscuous 모드) */
    handle = pcap_open_live("enp0s1", BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "pcap_open_live: %s\n", errbuf);
        return EXIT_FAILURE;
    }

    /* Step 2: BPF 필터 컴파일 및 적용 (TCP만 캡처) */
    pcap_compile(handle, &fp, filter_exp, 0, net);
    if (pcap_setfilter(handle, &fp) != 0) {
        pcap_perror(handle, "Error:");
        exit(EXIT_FAILURE);
    }

    /* Step 3: 패킷 캡처 루프 (Ctrl-C로 종료) */
    printf("Capturing TCP packets on enp0s1... (Ctrl-C to stop)\n\n");
    pcap_loop(handle, -1, got_packet, NULL);

    pcap_close(handle);
    return 0;
}
