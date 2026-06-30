#include <stdlib.h>
#include <stdio.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <ctype.h>
#include "myheader.h"

void got_packet(u_char *args, const struct pcap_pkthdr *header,
                              const u_char *packet)
{
  struct ethheader *eth = (struct ethheader *)packet;

  if (ntohs(eth->ether_type) == 0x0800) { // 0x0800 is IP type

    struct ipheader *ip = (struct ipheader *)
                           (packet + sizeof(struct ethheader));

    /* IP Header Length는 4바이트 단위 값이므로 4를 곱해야 실제 byte 길이 */
    int ip_header_len = ip->iph_ihl * 4;

    /* TCP가 아니면(UDP, ICMP 등) 무시하고 종료 */
    if (ip->iph_protocol != IPPROTO_TCP) {
        return;
    }

    printf("\n================== TCP Packet Captured ==================\n");

    /* ---------- Ethernet Header ---------- */
    printf("[Ethernet Header]\n");
    printf("   Src MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
           eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
    printf("   Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
           eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);

    /* ---------- IP Header ---------- */
    printf("[IP Header] (header length: %d bytes)\n", ip_header_len);
    printf("   Src IP: %s\n", inet_ntoa(ip->iph_sourceip));
    printf("   Dst IP: %s\n", inet_ntoa(ip->iph_destip));

    /* ---------- TCP Header ---------- */
    /* TCP 헤더 시작 위치 = Ethernet(14) + IP Header 실제 길이(가변) */
    struct tcpheader *tcp = (struct tcpheader *)
                             (packet + sizeof(struct ethheader) + ip_header_len);

    /* Data Offset도 4바이트 단위 값이므로 TH_OFF 매크로 결과에 4를 곱함 */
    int tcp_header_len = TH_OFF(tcp) * 4;

    printf("[TCP Header] (header length: %d bytes)\n", tcp_header_len);
    printf("   Src Port: %d\n", ntohs(tcp->tcp_sport));
    printf("   Dst Port: %d\n", ntohs(tcp->tcp_dport));

    /* ---------- HTTP Message (Application Layer Data) ---------- */
    /* Message 시작 위치 = Ethernet(14) + IP Header 길이 + TCP Header 길이 */
    int header_total_len = sizeof(struct ethheader) + ip_header_len + tcp_header_len;
    const u_char *payload = packet + header_total_len;
    int payload_len = header->caplen - header_total_len;

    if (payload_len > 0) {
        printf("[HTTP Message] (length: %d bytes)\n", payload_len);
        for (int i = 0; i < payload_len; i++) {
            putchar(isprint(payload[i]) ? payload[i] : '.');
        }
        printf("\n");
    } else {
        printf("[HTTP Message] : (no payload)\n");
    }
  }
}

int main()
{
  pcap_t *handle;
  char errbuf[PCAP_ERRBUF_SIZE];
  struct bpf_program fp;
  char filter_exp[] = "tcp";   // TCP만 캡처 (UDP 무시)
  bpf_u_int32 net = 0;

  // Step 1: Open live pcap session on NIC with name enp0s3
  handle = pcap_open_live("enp0s3", BUFSIZ, 1, 1000, errbuf);
  if (handle == NULL) {
      fprintf(stderr, "pcap_open_live() 실패: %s\n", errbuf);
      exit(EXIT_FAILURE);
  }

  // Step 2: Compile filter_exp into BPF psuedo-code
  if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
      pcap_perror(handle, "Error:");
      exit(EXIT_FAILURE);
  }
  if (pcap_setfilter(handle, &fp) != 0) {
      pcap_perror(handle, "Error:");
      exit(EXIT_FAILURE);
  }

  // Step 3: Capture packets
  pcap_loop(handle, -1, got_packet, NULL);

  pcap_close(handle);   //Close the handle
  return 0;
}
