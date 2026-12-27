#include "nopenos/nopenium.h"

#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#define NPI_MAGIC 0x3149504eu

int npi_send(int socket, const struct npi_message *message, int fd)
{
    uint32_t wire[16] = {htole32(NPI_MAGIC), htole32(NPI_VERSION), htole32(message->op),
                         htole32(message->id), htole32(message->serial), htole32(message->a),
                         htole32(message->b), htole32(message->c)};
    memcpy(wire + 8, message->text, sizeof(message->text));
    struct iovec data = {wire, sizeof(wire)};
    struct msghdr packet = {.msg_iov = &data, .msg_iovlen = 1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
    if (fd >= 0) {
        packet.msg_control = control.bytes;
        packet.msg_controllen = sizeof(control.bytes);
        struct cmsghdr *header = CMSG_FIRSTHDR(&packet);
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(header), &fd, sizeof(fd));
    }
    ssize_t result;
    do { result = sendmsg(socket, &packet, MSG_NOSIGNAL); } while (result < 0 && errno == EINTR);
    if (result == NPI_WIRE_BYTES)
        return 1;
    if (result >= 0)
        errno = EIO;
    return -1;
}

int npi_receive(int socket, struct npi_message *message, int *fd)
{
    uint32_t wire[16];
    struct iovec data = {wire, sizeof(wire)};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(8 * sizeof(int))]; } control = {0};
    struct msghdr packet = {.msg_iov = &data, .msg_iovlen = 1,
                            .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    ssize_t result;
    do { result = recvmsg(socket, &packet, MSG_CMSG_CLOEXEC); } while (result < 0 && errno == EINTR);
    if (result < 0)
        return -1;
    int received = -1, malformed = 0;
    for (struct cmsghdr *header = CMSG_FIRSTHDR(&packet); header; header = CMSG_NXTHDR(&packet, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
            header->cmsg_len < CMSG_LEN(0)) {
            malformed = 1;
            continue;
        }
        size_t count = (header->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < count; ++i) {
            int descriptor;
            memcpy(&descriptor, CMSG_DATA(header) + i * sizeof(int), sizeof(int));
            if (received < 0)
                received = descriptor;
            else {
                close(descriptor);
                malformed = 1;
            }
        }
    }
    if (result == NPI_WIRE_BYTES && !(packet.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) && !malformed &&
        le32toh(wire[0]) == NPI_MAGIC && le32toh(wire[1]) == NPI_VERSION) {
        *message = (struct npi_message){.op = le32toh(wire[2]), .id = le32toh(wire[3]),
            .serial = le32toh(wire[4]), .a = le32toh(wire[5]), .b = le32toh(wire[6]), .c = le32toh(wire[7])};
        memcpy(message->text, wire + 8, sizeof(message->text));
        *fd = received;
        return 1;
    }
    if (received >= 0)
        close(received);
    if (!result && received < 0)
        return 0;
    errno = EPROTO;
    return -1;
}

int npi_frame_file(const void *pixels, uint32_t width, uint32_t height)
{
    if (!pixels || !width || !height || width > NPI_MAX_W || height > NPI_MAX_H) {
        errno = EINVAL;
        return -1;
    }
    size_t bytes = (size_t)width * height * 4;
    int file = memfd_create("nopenium-frame", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (file < 0)
        return -1;
    const char *data = pixels;
    for (size_t done = 0; done < bytes;) {
        ssize_t count = write(file, data + done, bytes - done);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            close(file);
            return -1;
        }
        done += (size_t)count;
    }
    if (fcntl(file, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) < 0) {
        close(file);
        return -1;
    }
    return file;
}

struct npi_damage npi_damage_join(struct npi_damage a, struct npi_damage b)
{
    if (!a.width || !a.height)
        return b;
    if (!b.width || !b.height)
        return a;
    uint32_t x2 = a.x + a.width, y2 = a.y + a.height;
    if (b.x + b.width > x2) x2 = b.x + b.width;
    if (b.y + b.height > y2) y2 = b.y + b.height;
    if (b.x < a.x) a.x = b.x;
    if (b.y < a.y) a.y = b.y;
    a.width = x2 - a.x;
    a.height = y2 - a.y;
    return a;
}
