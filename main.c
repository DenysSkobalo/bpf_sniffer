#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <fcntl.h>
#include <net/bpf.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <sys/ioctl.h>

#ifndef BIOCSETBUFSIZE
#define BIOCSETBUFSIZE _IOW('B', 102, unsigned int)
#endif

int main() {
  int bpf;
  char *ifname = "en0";
  char dev[12];
  int i;

  for (i = 0; i < 255; i++) {
    snprintf(dev, sizeof(dev), "/dev/bpf%d", i);
    bpf = open(dev, O_RDWR);
    if (bpf >= 0)
      break;
  }
  if (bpf < 0) {
    perror("open /dev/bpf");
    exit(1);
  }

  struct ifreq ifr;
  strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
  if (ioctl(bpf, BIOCSETIF, &ifr) < 0) {
    perror("BIOCSETIF");
    exit(1);
  }

  int bufsize = 4096;
  if (ioctl(bpf, BIOCSETBUFSIZE, &bufsize) < 0) {
    perror("BIOCSETBUFSIZE");
  }

  unsigned char buffer[4096];
  unsigned char target_mac[6] = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc};
  while (1) {
    ssize_t n = read(bpf, buffer, sizeof(buffer));
    if (n < 0) {
      perror("read");
      continue;
    }

    struct ether_header *eth = (struct ether_header *)buffer;
    unsigned char *src = eth->ether_shost;
    unsigned char *dst = eth->ether_dhost;

    if (memcmp(src, target_mac, 6) == 0) {
      printf("Packet from target MAC detected!\n");
    }

    printf("SRC MAC: %02x:%02x:%02x:%02x:%02x:%02x\n", src[0], src[1], src[2],
           src[3], src[4], src[5]);
    printf("DST MAC: %02x:%02x:%02x:%02x:%02x:%02x\n", dst[0], dst[1], dst[2],
           dst[3], dst[4], dst[5]);
    printf("EtherType: 0x%04x\n\n", ntohs(eth->ether_type));
  }

  close(bpf);
  return 0;
}
