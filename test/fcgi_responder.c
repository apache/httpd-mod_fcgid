/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Minimal FastCGI responder for the functional test.  It replies with a
 * fixed marker followed by the QUERY_STRING parameter and the request
 * body it received, so the test can check both directions of the protocol.
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

#define FCGI_LISTENSOCK_FILENO 0
#define FCGI_HEADER_LEN        8
#define FCGI_VERSION_1         1
#define FCGI_BEGIN_REQUEST     1
#define FCGI_END_REQUEST       3
#define FCGI_PARAMS            4
#define FCGI_STDIN             5
#define FCGI_STDOUT            6
#define FCGI_RESPONDER         1

#define MARKER "hello-from-fcgid-ci"

static unsigned char params[32768];
static unsigned char body[16384];

static int read_full(int fd, unsigned char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = read(fd, buf, len);

        if (n <= 0)
            return -1;
        buf += n;
        len -= n;
    }
    return 0;
}

static int write_full(int fd, const unsigned char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, buf, len);

        if (n <= 0)
            return -1;
        buf += n;
        len -= n;
    }
    return 0;
}

/* Read one record of the given type, returning its content length */
static int read_record(int fd, int type, unsigned char *header,
                       unsigned char *buf, size_t size, size_t *len)
{
    unsigned char padding[255];

    if (read_full(fd, header, FCGI_HEADER_LEN) < 0
        || header[0] != FCGI_VERSION_1 || header[1] != type)
        return -1;
    *len = (header[4] << 8) | header[5];
    if (*len > size || read_full(fd, buf, *len) < 0)
        return -1;
    return read_full(fd, padding, header[6]);
}

/* Read a stream of records up to the empty one that terminates it */
static int read_stream(int fd, int type, unsigned char *buf, size_t size,
                       size_t *len)
{
    unsigned char header[FCGI_HEADER_LEN];
    size_t n;

    *len = 0;
    do {
        if (read_record(fd, type, header, buf + *len, size - *len, &n) < 0)
            return -1;
        *len += n;
    } while (n > 0);
    return 0;
}

static int read_length(const unsigned char **p, const unsigned char *end,
                       size_t *len)
{
    if (*p < end && **p < 0x80) {
        *len = *(*p)++;
        return 0;
    }
    if (end - *p < 4)
        return -1;
    *len = ((size_t)((*p)[0] & 0x7f) << 24) | ((*p)[1] << 16)
           | ((*p)[2] << 8) | (*p)[3];
    *p += 4;
    return 0;
}

/* Look up a name in a block of FastCGI name-value pairs */
static int find_param(const unsigned char *p, size_t len, const char *name,
                      const unsigned char **value, size_t *value_len)
{
    const unsigned char *end = p + len;
    size_t name_len;

    while (p < end) {
        if (read_length(&p, end, &name_len) < 0
            || read_length(&p, end, value_len) < 0
            || name_len > (size_t)(end - p)
            || *value_len > (size_t)(end - p) - name_len)
            return -1;
        if (name_len == strlen(name) && memcmp(p, name, name_len) == 0) {
            *value = p + name_len;
            return 0;
        }
        p += name_len + *value_len;
    }
    return -1;
}

static size_t put_header(unsigned char *out, int type,
                         const unsigned char *request, size_t len)
{
    out[0] = FCGI_VERSION_1;
    out[1] = (unsigned char)type;
    out[2] = request[2];
    out[3] = request[3];
    out[4] = (unsigned char)(len >> 8);
    out[5] = (unsigned char)len;
    out[6] = 0;
    out[7] = 0;
    return FCGI_HEADER_LEN;
}

static int handle_request(int fd)
{
    static unsigned char out[4 * FCGI_HEADER_LEN + 128
                             + sizeof(params) + sizeof(body)];
    unsigned char header[FCGI_HEADER_LEN], begin[8];
    const unsigned char *query;
    size_t len, params_len, body_len, query_len, content_len;
    unsigned char *content = out + FCGI_HEADER_LEN;

    if (read_record(fd, FCGI_BEGIN_REQUEST, header, begin, sizeof(begin),
                    &len) < 0
        || len != sizeof(begin)
        || ((begin[0] << 8) | begin[1]) != FCGI_RESPONDER
        || read_stream(fd, FCGI_PARAMS, params, sizeof(params),
                       &params_len) < 0
        || read_stream(fd, FCGI_STDIN, body, sizeof(body), &body_len) < 0
        || find_param(params, params_len, "QUERY_STRING", &query,
                      &query_len) < 0)
        return -1;

    content_len = sprintf((char *)content,
                          "Content-Type: text/plain\r\n\r\n"
                          MARKER "\nQUERY_STRING=%.*s\nstdin=",
                          (int)query_len, (const char *)query);
    memcpy(content + content_len, body, body_len);
    content_len += body_len;
    content[content_len++] = '\n';

    len = put_header(out, FCGI_STDOUT, header, content_len) + content_len;
    len += put_header(out + len, FCGI_STDOUT, header, 0);
    len += put_header(out + len, FCGI_END_REQUEST, header, 8);
    memset(out + len, 0, 8);
    len += 8;
    return write_full(fd, out, len);
}

int main(void)
{
    for (;;) {
        int fd = accept(FCGI_LISTENSOCK_FILENO, NULL, NULL);

        if (fd < 0 || handle_request(fd) < 0)
            return 1;
        close(fd);
    }
}
