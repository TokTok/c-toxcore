#include "TCP_common.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <vector>

#include "../testing/support/doubles/fake_memory.hh"
#include "crypto_core.h"
#include "logger.h"
#include "os_memory.h"
#include "os_random.h"

namespace {

TEST(TCP_common, PriorityQueueOrderingAndIntegrity)
{
    constexpr Network_Funcs mock_funcs = {
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        // Mock net_send to simulate a full buffer (returns 0)
        // This forces packets into the priority queue.
        [](void *obj, Socket sock, const uint8_t *buf, std::size_t len) {
            (void)obj;
            (void)sock;
            (void)buf;
            (void)len;
            return 0;
        },
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
    };

    TCP_Connection con;
    memset(&con, 0, sizeof(con));
    con.mem = os_memory();
    con.rng = os_random();
    Network ns = {&mock_funcs, nullptr};
    con.ns = &ns;

    Logger *logger = logger_new(con.mem);
    ASSERT_NE(logger, nullptr);

    // Minimal initialization to make write_packet_tcp_secure_connection happy
    // It calls encrypt_data_symmetric which needs shared_key and sent_nonce
    memset(con.shared_key, 0x42, sizeof(con.shared_key));
    memset(con.sent_nonce, 0x12, sizeof(con.sent_nonce));

    uint8_t data1[] = "packet1";
    uint8_t data2[] = "packet2";
    uint8_t data3[] = "packet3";

    // First packet: will fail net_send (mocked to 0) and go to add_priority
    // Queue: [packet1]
    int ret1 = write_packet_tcp_secure_connection(logger, &con, data1, sizeof(data1), true);
    ASSERT_EQ(ret1, 1);
    ASSERT_NE(con.priority_queue_start, nullptr);
    ASSERT_EQ(con.priority_queue_start, con.priority_queue_end);

    // Second packet: will go to add_priority
    // Queue: [packet1] -> [packet2]
    int ret2 = write_packet_tcp_secure_connection(logger, &con, data2, sizeof(data2), true);
    ASSERT_EQ(ret2, 1);
    ASSERT_NE(con.priority_queue_start->next, nullptr);
    ASSERT_EQ(con.priority_queue_start->next, con.priority_queue_end);

    // Third packet: will go to add_priority
    // WITH BUG: Queue becomes [packet1] -> [packet3], packet2 is LOST
    // WITHOUT BUG: Queue: [packet1] -> [packet2] -> [packet3]
    int ret3 = write_packet_tcp_secure_connection(logger, &con, data3, sizeof(data3), true);
    ASSERT_EQ(ret3, 1);

    // Verify integrity
    TCP_Priority_List *p = con.priority_queue_start;
    int count = 0;
    while (p) {
        count++;
        p = p->next;
    }

    // This is where it will fail if the change in
    // https://github.com/TokTok/c-toxcore/pull/2387 is applied.
    // The count will be 2 instead of 3.
    EXPECT_EQ(count, 3)
        << "Priority queue lost packets! (likely due to incorrect tail pointer usage)";

    // Clean up
    wipe_priority_list(con.mem, con.priority_queue_start);
    logger_kill(logger);
}

TEST(TCP_common, PriorityQueueIsBoundedUntilDrained)
{
    constexpr Network_Funcs mock_funcs = {
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        // `send`: nothing goes out until the test makes the socket writable.
        [](void *obj, Socket sock, const uint8_t *buf, std::size_t len) {
            (void)sock;
            (void)buf;
            return *static_cast<const bool *>(obj) ? static_cast<int>(len) : 0;
        },
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
    };

    bool writable = false;
    TCP_Connection con;
    memset(&con, 0, sizeof(con));
    con.mem = os_memory();
    con.rng = os_random();
    Network ns = {&mock_funcs, &writable};
    con.ns = &ns;

    Logger *logger = logger_new(con.mem);
    ASSERT_NE(logger, nullptr);

    memset(con.shared_key, 0x42, sizeof(con.shared_key));
    memset(con.sent_nonce, 0x12, sizeof(con.sent_nonce));

    uint8_t data[] = "packet";

    for (uint32_t i = 0; i < TCP_MAX_PRIORITY_PACKETS; ++i) {
        ASSERT_EQ(write_packet_tcp_secure_connection(logger, &con, data, sizeof(data), true), 1);
    }

    uint8_t nonce[CRYPTO_NONCE_SIZE];
    memcpy(nonce, con.sent_nonce, sizeof(nonce));
    EXPECT_EQ(write_packet_tcp_secure_connection(logger, &con, data, sizeof(data), true), 0);
    EXPECT_EQ(memcmp(nonce, con.sent_nonce, sizeof(nonce)), 0);

    writable = true;
    EXPECT_EQ(send_pending_data(logger, &con), 0);
    EXPECT_EQ(con.priority_queue_length, 0u);

    writable = false;
    EXPECT_EQ(write_packet_tcp_secure_connection(logger, &con, data, sizeof(data), true), 1);

    wipe_priority_list(con.mem, con.priority_queue_start);
    logger_kill(logger);
}

// A socket which takes only part of the first packet. After that, allocations fail.
struct FullSocket {
    std::size_t first_write;
    bool first = true;
    bool out_of_memory = false;
    std::vector<std::uint8_t> bytes = {};
};

// Sends 2 priority packets. There is no memory to queue what's left of the first one.
void send_without_queue_memory(std::size_t first_write, int first_result)
{
    FullSocket sock{first_write};
    Network_Funcs funcs{};
    funcs.send = [](void *obj, Socket, const std::uint8_t *buf, std::size_t len) {
        auto &s = *static_cast<FullSocket *>(obj);
        const std::size_t sent = s.first ? s.first_write : len;
        s.out_of_memory = s.first;
        s.first = false;
        s.bytes.insert(s.bytes.end(), buf, buf + sent);
        return static_cast<int>(sent);
    };
    const Network ns = {&funcs, &sock};

    tox::test::FakeMemory fake_memory;
    fake_memory.set_failure_injector([&sock](std::size_t) { return sock.out_of_memory; });
    const Memory mem = fake_memory.c_memory();

    Logger *logger = logger_new(os_memory());
    ASSERT_NE(logger, nullptr);

    TCP_Connection con{};
    con.mem = &mem;
    con.rng = os_random();
    con.ns = &ns;

    const std::vector<std::uint8_t> first = {1, 2, 3};
    const std::vector<std::uint8_t> second = {4, 5, 6};
    EXPECT_EQ(write_packet_tcp_secure_connection(logger, &con, first.data(), first.size(), true),
        first_result);
    sock.out_of_memory = false;
    EXPECT_EQ(
        write_packet_tcp_secure_connection(logger, &con, second.data(), second.size(), true), 1);
    logger_kill(logger);

    // The peer can read everything that was reported as sent.
    std::vector<std::vector<std::uint8_t>> expected = {second};
    if (first_result == 1) {
        expected.insert(expected.begin(), first);
    }

    std::uint8_t nonce[CRYPTO_NONCE_SIZE] = {0};
    std::size_t pos = 0;
    for (const auto &packet : expected) {
        const std::size_t encrypted_size = packet.size() + CRYPTO_MAC_SIZE;
        pos += sizeof(std::uint16_t);
        ASSERT_LE(pos + encrypted_size, sock.bytes.size());
        std::vector<std::uint8_t> plain(packet.size());
        ASSERT_EQ(decrypt_data_symmetric(os_memory(), con.shared_key, nonce,
                      sock.bytes.data() + pos, encrypted_size, plain.data()),
            static_cast<int>(packet.size()));
        EXPECT_EQ(plain, packet);
        increment_nonce(nonce);
        pos += encrypted_size;
    }
    EXPECT_EQ(pos, sock.bytes.size());
}

TEST(TCP_common, KeepsPartOfPriorityPacketWithoutQueueMemory) { send_without_queue_memory(1, 1); }

TEST(TCP_common, DroppedPriorityPacketDoesNotUseUpNonce) { send_without_queue_memory(0, 0); }

}
