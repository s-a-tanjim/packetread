// Socket filter used only for unfiltered, native Ethernet live statistics.
#include <linux/bpf.h>
#include <linux/if_packet.h>

#define SECTION(name) __attribute__((section(name), used))

struct totals {
    __u64 packets;
    __u64 bytes;
};

struct {
    __u32 type, key_size, value_size, max_entries, map_flags;
} totals_map SECTION("maps") = {
    BPF_MAP_TYPE_PERCPU_ARRAY, sizeof(__u32), sizeof(struct totals), 1, 0
};

static void *(*const lookup)(void *, const void *) = (void *)BPF_FUNC_map_lookup_elem;
const volatile __u32 loopback = 0;

SECTION("socket")
int count_traffic(struct __sk_buff *skb)
{
    // libpcap delivers only the incoming copy on Linux loopback.
    if (loopback && skb->pkt_type == PACKET_OUTGOING)
        return 0;

    __u32 key = 0;
    struct totals *total = lookup(&totals_map, &key);
    if (total) {
        // libpcap restores an offloaded VLAN tag at Ethernet offset 12.
        __u64 bytes = skb->len;
        if (skb->vlan_present && bytes >= 12)
            bytes += 4;
        total->packets++;
        total->bytes += bytes;
    }
    // Suppress delivery to this statistics socket only.
    return 0;
}

char program_license[] SECTION("license") = "MIT";
