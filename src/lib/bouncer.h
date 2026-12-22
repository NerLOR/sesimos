
#ifndef SESIMOS_BOUNCER_H
#define SESIMOS_BOUNCER_H

#include "http.h"
#include <netinet/in.h>

#define BOUNCER_SLOTS 60
#define BOUNCER_SECONDS_PER_SLOT 60

#define BOUNCER_CID_MASK_ID       0x00fffff
#define BOUNCER_CID_FLAG_NO_RDNS  0x0100000
#define BOUNCER_CID_FLAG_DOMESTIC 0x0200000
#define BOUNCER_CID_FLAG_FOREIGN  0x0400000
#define BOUNCER_CID_FLAG_CRAWLER  0x0800000
#define BOUNCER_CID_FLAG_RETAIL   0x1000000
#define BOUNCER_CID_FLAG_ODD_PORT 0x2000000
#define BOUNCER_CID_FLAG_IPV6     0x4000000

#define BOUNCER_FLAG_NO_RDNS  0x0001
#define BOUNCER_FLAG_DOMESTIC 0x0002
#define BOUNCER_FLAG_FOREIGN  0x0004
#define BOUNCER_FLAG_CRAWLER  0x0008
#define BOUNCER_FLAG_RETAIL   0x0010
#define BOUNCER_FLAG_ODD_PORT 0x0020
#define BOUNCER_FLAG_IPV6     0x0040
#define BOUNCER_FLAG_ALTERED  0x0100
#define BOUNCER_FLAG_CACHED   0x0200
#define BOUNCER_FLAG_UNK_HOST 0x0400

int bouncer_init(void);

void bouncer_destroy(void);

int bouncer_get_cid(const struct sockaddr_in6 *addr, const char *hostname);

int bouncer_authorize(int cid, const char *method, const char *uri, const char *accept, const char *ua, const char *referer, int mode);

void bouncer_record(int cid, const char *method, status_code_t status_code);

#endif //SESIMOS_BOUNCER_H
