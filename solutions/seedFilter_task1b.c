/*
 * seedFilter.c - REFERENCE SOLUTION for Task 1.B, item 3 (instructors only).
 *
 * Starts from the official Labsetup/Files/packet_filter/seedFilter.c and adds
 * two hook functions registered on the SAME hook (NF_INET_LOCAL_IN):
 *   blockICMP   - other computers cannot ping the VM (10.9.0.1)
 *   blockTelnet - other computers cannot telnet into the VM (10.9.0.1)
 * printInfo and blockUDP from the sample code are kept.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmp.h>
#include <linux/if_ether.h>
#include <linux/inet.h>

static struct nf_hook_ops hook1, hook2, hook3, hook4;

#define VM_IP "10.9.0.1"

unsigned int blockUDP(void *priv, struct sk_buff *skb,
                      const struct nf_hook_state *state)
{
   struct iphdr *iph;
   struct udphdr *udph;
   u16  port   = 53;
   char ip[16] = "8.8.8.8";
   u32  ip_addr;

   if (!skb) return NF_ACCEPT;
   iph = ip_hdr(skb);
   in4_pton(ip, -1, (u8 *)&ip_addr, '\0', NULL);
   if (iph->protocol == IPPROTO_UDP) {
       udph = udp_hdr(skb);
       if (iph->daddr == ip_addr && ntohs(udph->dest) == port) {
            printk(KERN_WARNING "*** Dropping %pI4 (UDP), port %d\n", &(iph->daddr), port);
            return NF_DROP;
       }
   }
   return NF_ACCEPT;
}

unsigned int printInfo(void *priv, struct sk_buff *skb,
                       const struct nf_hook_state *state)
{
   struct iphdr *iph;
   char *hook;
   char *protocol;

   switch (state->hook) {
     case NF_INET_LOCAL_IN:     hook = "LOCAL_IN";     break;
     case NF_INET_LOCAL_OUT:    hook = "LOCAL_OUT";    break;
     case NF_INET_PRE_ROUTING:  hook = "PRE_ROUTING";  break;
     case NF_INET_POST_ROUTING: hook = "POST_ROUTING"; break;
     case NF_INET_FORWARD:      hook = "FORWARD";      break;
     default:                   hook = "IMPOSSIBLE";   break;
   }
   printk(KERN_INFO "*** %s\n", hook);
   iph = ip_hdr(skb);
   switch (iph->protocol) {
     case IPPROTO_UDP:  protocol = "UDP";   break;
     case IPPROTO_TCP:  protocol = "TCP";   break;
     case IPPROTO_ICMP: protocol = "ICMP";  break;
     default:           protocol = "OTHER"; break;
   }
   printk(KERN_INFO "    %pI4  --> %pI4 (%s)\n", &(iph->saddr), &(iph->daddr), protocol);
   return NF_ACCEPT;
}

/* NEW: drop ICMP echo-requests addressed to the VM */
unsigned int blockICMP(void *priv, struct sk_buff *skb,
                       const struct nf_hook_state *state)
{
   struct iphdr *iph;
   struct icmphdr *icmph;
   u32 vm_ip;

   if (!skb) return NF_ACCEPT;
   iph = ip_hdr(skb);
   in4_pton(VM_IP, -1, (u8 *)&vm_ip, '\0', NULL);
   if (iph->protocol == IPPROTO_ICMP && iph->daddr == vm_ip) {
       icmph = (struct icmphdr *)((u8 *)iph + iph->ihl * 4);
       if (icmph->type == ICMP_ECHO) {
           printk(KERN_WARNING "*** Dropping ping from %pI4 to %pI4\n", &(iph->saddr), &(iph->daddr));
           return NF_DROP;
       }
   }
   return NF_ACCEPT;
}

/* NEW: drop TCP packets to port 23 (telnet) of the VM */
unsigned int blockTelnet(void *priv, struct sk_buff *skb,
                         const struct nf_hook_state *state)
{
   struct iphdr *iph;
   struct tcphdr *tcph;
   u32 vm_ip;

   if (!skb) return NF_ACCEPT;
   iph = ip_hdr(skb);
   in4_pton(VM_IP, -1, (u8 *)&vm_ip, '\0', NULL);
   if (iph->protocol == IPPROTO_TCP && iph->daddr == vm_ip) {
       tcph = (struct tcphdr *)((u8 *)iph + iph->ihl * 4);
       if (ntohs(tcph->dest) == 23) {
           printk(KERN_WARNING "*** Dropping telnet from %pI4 to %pI4\n", &(iph->saddr), &(iph->daddr));
           return NF_DROP;
       }
   }
   return NF_ACCEPT;
}

int registerFilter(void)
{
   printk(KERN_INFO "Registering filters.\n");

   hook1.hook = printInfo;
   hook1.hooknum = NF_INET_LOCAL_OUT;
   hook1.pf = PF_INET;
   hook1.priority = NF_IP_PRI_FIRST;
   nf_register_net_hook(&init_net, &hook1);

   hook2.hook = blockUDP;
   hook2.hooknum = NF_INET_POST_ROUTING;
   hook2.pf = PF_INET;
   hook2.priority = NF_IP_PRI_FIRST;
   nf_register_net_hook(&init_net, &hook2);

   /* Two different functions on the SAME hook (LOCAL_IN: packets for this host) */
   hook3.hook = blockICMP;
   hook3.hooknum = NF_INET_LOCAL_IN;
   hook3.pf = PF_INET;
   hook3.priority = NF_IP_PRI_FIRST;
   nf_register_net_hook(&init_net, &hook3);

   hook4.hook = blockTelnet;
   hook4.hooknum = NF_INET_LOCAL_IN;
   hook4.pf = PF_INET;
   hook4.priority = NF_IP_PRI_FIRST;
   nf_register_net_hook(&init_net, &hook4);

   return 0;
}

void removeFilter(void)
{
   printk(KERN_INFO "The filters are being removed.\n");
   nf_unregister_net_hook(&init_net, &hook1);
   nf_unregister_net_hook(&init_net, &hook2);
   nf_unregister_net_hook(&init_net, &hook3);   /* never forget to unregister */
   nf_unregister_net_hook(&init_net, &hook4);
}

module_init(registerFilter);
module_exit(removeFilter);

MODULE_LICENSE("GPL");
