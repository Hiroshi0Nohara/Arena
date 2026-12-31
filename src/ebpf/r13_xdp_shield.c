// Reach13 XDP shield for eBPF-for-Windows + XDP-for-Windows (custom program).
// Built for: HP EliteBook 845 G8 / RTL8822CE / Windows 11 Pro 26H2 client.
// Pattern follows upstream tests/sample/droppacket.c (SEC("xdp"), xdp_md_t,
// ARRAY counter maps); logic is original to Reach13.
//
// WHAT IT DOES (every packet, in kernel, before the TCP/IP stack):
//   * DROP inbound LAN noise that never carries useful lecture/stream traffic:
//     NetBIOS name/datagram (UDP 137/138), LLMNR (UDP 5355), and multicast
//     mDNS (UDP 5353 to ff02::/224.0.0.0/4). These are the spoofable
//     name-resolution and broadcast-storm packets that wake the radio and
//     burn airtime on a shared 2.4 GHz cell.
//   * PASS everything else untouched (no rewriting, no redirect).
//   * COUNT decisions in an ARRAY map: [0]=pass [1]=dropped_noise
//     [2]=ipv4_seen [3]=ipv6_seen. Read via `netsh ebpf show programs`
//     companion tooling / ebpfapi map lookup; counters prove it is live.
//
// Compile (upstream recipe): clang -target bpf -O2 -Werror -c r13_xdp_shield.c
// Load: netsh ebpf add program filename=r13_xdp_shield.o type=xdp/pass interface="Wi-Fi" pinned=first
#include "bpf_endian.h"
#include "bpf_helpers.h"
#include "net/if_ether.h"
#include "net/ip.h"
#include "net/udp.h"
#include "xdp_hooks.h"

#ifndef __always_inline
#define __always_inline static inline __attribute__((always_inline))
#endif

struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, uint32_t);
    __type(value, uint64_t);
    __uint(max_entries, 4);
} r13_counters SEC(".maps");

__always_inline void
count_at(uint32_t idx)
{
    uint64_t* counter = bpf_map_lookup_elem(&r13_counters, &idx);
    if (counter != NULL) {
        *counter = *counter + 1;
    }
}

__always_inline int
noise_port(uint16_t port_host_order, int is_multicast_or_broadcast)
{
    if (port_host_order == 137 || port_host_order == 138 || port_host_order == 5355) {
        return 1;
    }
    if (port_host_order == 5353 && is_multicast_or_broadcast) {
        return 1;
    }
    return 0;
}

SEC("xdp")
int
r13_xdp_shield(xdp_md_t* ctx)
{
    void* data = (void*)(long)ctx->data;
    void* data_end = (void*)(long)ctx->data_end;

    if ((char*)data + sizeof(ETHERNET_HEADER) > (char*)data_end) {
        return XDP_PASS;
    }
    ETHERNET_HEADER* eth = (ETHERNET_HEADER*)data;
    uint16_t ethertype = ntohs(eth->Type);

    if (ethertype == 0x0800) {
        // IPv4
        count_at(2);
        if ((char*)data + sizeof(ETHERNET_HEADER) + sizeof(IPV4_HEADER) > (char*)data_end) {
            goto pass;
        }
        IPV4_HEADER* ip4 = (IPV4_HEADER*)((char*)data + sizeof(ETHERNET_HEADER));
        if (ip4->Protocol != 17) { // UDP only; all other protocols pass untouched
            goto pass;
        }
        uint32_t ihl_words = ip4->HeaderLength;
        if (ihl_words < 5 || ihl_words > 15) {
            goto pass;
        }
        char* udp_ptr = (char*)ip4 + sizeof(uint32_t) * ihl_words;
        if (udp_ptr + sizeof(UDP_HEADER) > (char*)data_end) {
            goto pass;
        }
        UDP_HEADER* udp = (UDP_HEADER*)udp_ptr;
        uint16_t dport = ntohs(udp->destPort);
        uint8_t* dst = (uint8_t*)ip4 + 16; // IPv4 destination address, network order
        int mcast_bcast = 0;
        if ((*dst & 0xF0) == 0xE0) {
            mcast_bcast = 1; // 224.0.0.0/4
        }
        if (dst[0] == 0xFF && dst[1] == 0xFF && dst[2] == 0xFF && dst[3] == 0xFF) {
            mcast_bcast = 1; // limited broadcast
        }
        if (noise_port(dport, mcast_bcast)) {
            count_at(1);
            return XDP_DROP;
        }
        goto pass;
    }

    if (ethertype == 0x86DD) {
        // IPv6
        count_at(3);
        if ((char*)data + sizeof(ETHERNET_HEADER) + sizeof(IPV6_HEADER) > (char*)data_end) {
            goto pass;
        }
        IPV6_HEADER* ip6 = (IPV6_HEADER*)((char*)data + sizeof(ETHERNET_HEADER));
        if (ip6->NextHeader != 17) { // UDP only (no extension-header walking: pass otherwise)
            goto pass;
        }
        UDP_HEADER* udp = (UDP_HEADER*)((char*)data + sizeof(ETHERNET_HEADER) + sizeof(IPV6_HEADER));
        if ((char*)udp + sizeof(UDP_HEADER) > (char*)data_end) {
            goto pass;
        }
        uint16_t dport = ntohs(udp->destPort);
        uint8_t* dst6 = (uint8_t*)ip6 + 24; // IPv6 destination address
        int mcast = (*dst6 == 0xFF);
        if (noise_port(dport, mcast)) {
            count_at(1);
            return XDP_DROP;
        }
        goto pass;
    }

pass:
    count_at(0);
    return XDP_PASS;
}
