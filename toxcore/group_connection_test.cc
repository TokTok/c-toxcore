// clang-format off
#include "group_connection.h"
// clang-format on

#include <gtest/gtest.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "../testing/support/public/simulation.hh"
#include "../testing/support/public/tox_network.hh"
#include "Messenger.h"
#include "group_chats.h"
#include "group_common.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "network.h"
#include "os_memory.h"
#include "os_random.h"
#include "tox.h"
#include "tox_struct.h"

namespace {

using tox::test::SimulatedNode;

// Alice and Bob share a private group on a simulated network that can drop
// packets between them.
class GroupLossless : public ::testing::Test {
protected:
    void SetUp() override
    {
        ASSERT_NE(alice_, nullptr);
        ASSERT_NE(bob_, nullptr);
        ASSERT_TRUE(
            tox::test::connect_friends(sim_, *alice_node_, alice_.get(), *bob_node_, bob_.get()));

        tox_callback_group_invite(bob_.get(),
            [](Tox *tox, uint32_t friend_number, const uint8_t *data, size_t length,
                const uint8_t *, size_t, void *user_data) {
                const uint8_t name[] = "bob";
                static_cast<GroupLossless *>(user_data)->bob_group_ = tox_group_invite_accept(
                    tox, friend_number, data, length, name, sizeof(name) - 1, nullptr, 0, nullptr);
            });
        tox_callback_group_self_join(bob_.get(), [](Tox *, uint32_t, void *user_data) {
            static_cast<GroupLossless *>(user_data)->joined_ = true;
        });
        tox_callback_group_join_fail(
            bob_.get(), [](Tox *, uint32_t, Tox_Group_Join_Fail, void *user_data) {
                ++static_cast<GroupLossless *>(user_data)->join_failures_;
            });
        tox_callback_group_message(bob_.get(),
            [](Tox *, uint32_t, uint32_t, Tox_Message_Type, const uint8_t *message, size_t length,
                uint32_t, void *user_data) {
                static_cast<GroupLossless *>(user_data)->received_.emplace_back(
                    reinterpret_cast<const char *>(message), length);
            });

        const uint8_t group_name[] = "lossless";
        const uint8_t name[] = "alice";
        Tox_Err_Group_New err;
        alice_group_ = tox_group_new(alice_.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, group_name,
            sizeof(group_name) - 1, name, sizeof(name) - 1, &err);
        ASSERT_EQ(err, TOX_ERR_GROUP_NEW_OK);
        ASSERT_TRUE(tox_group_invite_friend(alice_.get(), alice_group_, 0, nullptr));

        run_until([&]() { return joined_; }, 30000);
        ASSERT_TRUE(joined_);
        run_for(5000);
        const GC_Connection *alice_conn = conn(alice_.get(), alice_group_);
        const GC_Connection *bob_conn = conn(bob_.get(), bob_group_);
        ASSERT_NE(alice_conn, nullptr);
        ASSERT_NE(bob_conn, nullptr);
        ASSERT_TRUE(alice_conn->confirmed);
        ASSERT_TRUE(bob_conn->confirmed);

        sim_.net().add_filter([this](tox::test::Packet &p) { return !(drop_ && drop_(p)); });
    }

    // The filter outlives the test's locals.
    void TearDown() override { drop_ = nullptr; }

    static bool is_group_packet(const tox::test::Packet &p, uint8_t type, const SimulatedNode &to)
    {
        return !p.data.empty() && p.data[0] == type && ip_equal(&p.to.ip, &to.ip);
    }

    // Peer 0 is us, so peer 1 is the other one.
    static GC_Connection *conn(const Tox *tox, uint32_t group_number)
    {
        GC_Chat *chat = gc_get_group(tox->m->group_handler, group_number);
        return chat == nullptr ? nullptr : get_gc_connection(chat, 1);
    }

    void send(const std::string &message)
    {
        Tox_Err_Group_Send_Message err;
        tox_group_send_message(alice_.get(), alice_group_, TOX_MESSAGE_TYPE_NORMAL,
            reinterpret_cast<const uint8_t *>(message.data()), message.size(), &err);
        EXPECT_EQ(err, TOX_ERR_GROUP_SEND_MESSAGE_OK);
    }

    void run_until(std::function<bool()> condition, uint64_t timeout_ms)
    {
        sim_.run_until(
            [&]() {
                tox_iterate(alice_.get(), this);
                tox_iterate(bob_.get(), this);
                return condition();
            },
            timeout_ms);
    }

    void run_for(uint64_t ms)
    {
        run_until([]() { return false; }, ms);
    }

    void watch_bob()
    {
        tox_callback_group_peer_join(alice_.get(), [](Tox *, uint32_t, uint32_t, void *user_data) {
            ++static_cast<GroupLossless *>(user_data)->bob_joins_;
        });
        tox_callback_group_peer_name(alice_.get(),
            [](Tox *, uint32_t, uint32_t, const uint8_t *name, size_t length, void *user_data) {
                static_cast<GroupLossless *>(user_data)->bob_name_.assign(
                    reinterpret_cast<const char *>(name), length);
            });
    }

    std::function<bool(const tox::test::Packet &)> drop_;

    tox::test::Simulation sim_{12345};
    std::unique_ptr<SimulatedNode> alice_node_ = sim_.create_node();
    std::unique_ptr<SimulatedNode> bob_node_ = sim_.create_node();
    SimulatedNode::ToxPtr alice_ = alice_node_->create_tox();
    SimulatedNode::ToxPtr bob_ = bob_node_->create_tox();
    uint32_t alice_group_ = 0;
    uint32_t bob_group_ = 0;
    bool joined_ = false;
    // Bob as Alice's client sees him.
    std::string bob_name_ = "bob";
    int bob_joins_ = 0;
    std::vector<std::string> received_;
    int join_failures_ = 0;
};

// Alice was offline when the password changed. Bob comes back with the new one.
TEST_F(GroupLossless, KeepsTryingWhenAPeerHasAnOldPassword)
{
    const uint8_t old_password[] = {'o', 'l', 'd'};
    ASSERT_TRUE(tox_group_set_password(
        alice_.get(), alice_group_, old_password, sizeof(old_password), nullptr));
    run_for(1000);
    // The founder always knows the new one, so that can't be Alice.
    GC_Chat *bob_chat = gc_get_group(bob_->m->group_handler, bob_group_);
    ASSERT_NE(bob_chat, nullptr);
    bob_chat->shared_state.founder_public_key.enc[0] ^= 1;

    // Even if Alice's lossless packets are lost or arrive after her reject, Bob keeps trying.
    drop_ = [&](const tox::test::Packet &p) {
        return is_group_packet(p, NET_PACKET_GC_LOSSLESS, *bob_node_);
    };

    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(bob_.get(), bob_group_, chat_id, nullptr));
    const uint8_t name[] = "bob";
    const uint8_t new_password[] = {'n', 'e', 'w'};
    tox_group_join(
        bob_.get(), chat_id, name, sizeof(name) - 1, new_password, sizeof(new_password), nullptr);
    run_for(10000);

    EXPECT_EQ(join_failures_, 0);
}

// Bob rejoins with the wrong password and the founder rejects him.
TEST_F(GroupLossless, FailsWhenFounderRejectsRejoinPassword)
{
    const uint8_t password[] = {'o', 'l', 'd'};
    ASSERT_TRUE(
        tox_group_set_password(alice_.get(), alice_group_, password, sizeof(password), nullptr));
    run_for(1000);

    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(bob_.get(), bob_group_, chat_id, nullptr));
    const uint8_t name[] = "bob";
    const uint8_t wrong_password[] = {'b', 'a', 'd'};
    tox_group_join(bob_.get(), chat_id, name, sizeof(name) - 1, wrong_password,
        sizeof(wrong_password), nullptr);
    run_for(10000);

    EXPECT_EQ(join_failures_, 1);
}

class GroupKeyRotation : public GroupLossless, public ::testing::WithParamInterface<int> {
protected:
    void SetUp() override
    {
        GroupLossless::SetUp();
        tox_callback_group_message(alice_.get(), count_message);
        tox_callback_group_message(bob_.get(), count_message);
        tox_callback_group_peer_exit(alice_.get(), count_exit);
        tox_callback_group_peer_exit(bob_.get(), count_exit);
    }

    static void count_message(Tox *, uint32_t, uint32_t, Tox_Message_Type, const uint8_t *, size_t,
        uint32_t, void *user_data)
    {
        ++static_cast<GroupKeyRotation *>(user_data)->messages_;
    }

    static void count_exit(Tox *, uint32_t, uint32_t, Tox_Group_Exit_Type, const uint8_t *, size_t,
        const uint8_t *, size_t, void *user_data)
    {
        ++static_cast<GroupKeyRotation *>(user_data)->exits_;
    }

    static std::vector<uint8_t> shared_key(const GC_Connection *gconn)
    {
        const uint8_t *key = gconn->session_keys->shared_key;
        return std::vector<uint8_t>(key, key + CRYPTO_SHARED_KEY_SIZE);
    }

    int messages_ = 0;
    int exits_ = 0;
};

TEST_P(GroupKeyRotation, SurvivesALostPacket)
{
    GC_Connection *alice_conn = conn(alice_.get(), alice_group_);
    GC_Connection *bob_conn = conn(bob_.get(), bob_group_);
    GC_Connection *asking = alice_conn->self_is_closer ? alice_conn : bob_conn;
    GC_Connection *answering = alice_conn->self_is_closer ? bob_conn : alice_conn;
    const std::vector<uint8_t> old_key = shared_key(alice_conn);

    // The 5 minutes are over for the answering peer first.
    asking->last_key_rotation -= 295;
    answering->last_key_rotation -= 300;
    run_until([&]() { return asking->pending_key_rotation_request; }, 10000);
    ASSERT_TRUE(asking->pending_key_rotation_request);

    int packets = 0;
    drop_ = [&](const tox::test::Packet &p) {
        return (is_group_packet(p, NET_PACKET_GC_LOSSLESS, *alice_node_)
                   || is_group_packet(p, NET_PACKET_GC_LOSSLESS, *bob_node_)
                   || is_group_packet(p, NET_PACKET_GC_LOSSY, *alice_node_)
                   || is_group_packet(p, NET_PACKET_GC_LOSSY, *bob_node_))
            && packets++ == GetParam();
    };

    const uint8_t message[] = {'a'};
    tox_group_send_message(
        alice_.get(), alice_group_, TOX_MESSAGE_TYPE_NORMAL, message, sizeof(message), nullptr);
    tox_group_send_message(
        bob_.get(), bob_group_, TOX_MESSAGE_TYPE_NORMAL, message, sizeof(message), nullptr);
    // Longer than we wait for an ack.
    run_for(70000);

    EXPECT_EQ(exits_, 0);
    EXPECT_EQ(messages_, 2);
    ASSERT_NE(conn(alice_.get(), alice_group_), nullptr);
    ASSERT_NE(conn(bob_.get(), bob_group_), nullptr);
    EXPECT_NE(shared_key(conn(alice_.get(), alice_group_)), old_key);
    EXPECT_EQ(
        shared_key(conn(alice_.get(), alice_group_)), shared_key(conn(bob_.get(), bob_group_)));
}

INSTANTIATE_TEST_SUITE_P(Packets, GroupKeyRotation, ::testing::Range(0, 10));

// Bob gets the second message first and keeps it until the first comes. His
// ack then stops Alice from sending it again.
TEST_F(GroupLossless, AcknowledgesAMessageHeldForAnEarlierOne)
{
    const std::string first(1, 'a');
    const std::string second(400, 'b');
    constexpr size_t kLarge = 200;

    // The first send of the first message is lost.
    bool lost_first = false;
    int sends_of_second = 0;
    drop_ = [&](const tox::test::Packet &p) {
        if (!is_group_packet(p, NET_PACKET_GC_LOSSLESS, *bob_node_)) {
            return false;
        }
        if (p.data.size() < kLarge) {
            return !std::exchange(lost_first, true);
        }
        ++sends_of_second;
        return false;
    };

    // Send them 1 s apart, so Bob acks the second message before Alice would send it
    // again.
    send(first);
    run_for(1000);
    send(second);
    run_for(10000);

    EXPECT_TRUE(lost_first);
    EXPECT_EQ(sends_of_second, 1);
}

TEST_F(GroupLossless, ReceivesMessagesAfterRejectingAFragmentedOne)
{
    // Longer than the maximum message.
    const std::vector<uint8_t> invalid(2 * MAX_GC_MESSAGE_SIZE, GM_PLAIN_MESSAGE);
    ASSERT_TRUE(
        gcc_send_lossless_packet_fragments(gc_get_group(alice_->m->group_handler, alice_group_),
            conn(alice_.get(), alice_group_), invalid.data(), invalid.size(), GP_BROADCAST));
    send("hello");
    run_for(10000);

    EXPECT_EQ(received_, std::vector<std::string>{"hello"});
}

// Alice sends a message when Bob joins. We drop his request for peer info.
TEST_F(GroupLossless, ReceivesAMessageSentWhenHeJoins)
{
    ASSERT_TRUE(tox_group_leave(bob_.get(), bob_group_, nullptr, 0, nullptr));
    run_for(5000);
    ASSERT_EQ(conn(alice_.get(), alice_group_), nullptr);

    watch_bob();
    bool got_info = false;
    bool lost = false;
    drop_ = [&](const tox::test::Packet &p) {
        if (lost || !is_group_packet(p, NET_PACKET_GC_LOSSLESS, *alice_node_)) {
            return false;
        }
        lost = got_info;
        got_info = got_info || p.data.size() > MAX_GC_NICK_SIZE;
        return lost;
    };
    ASSERT_TRUE(tox_group_invite_friend(alice_.get(), alice_group_, 0, nullptr));
    run_until([&]() { return bob_joins_ == 1; }, 20000);
    send("welcome");
    run_for(20000);

    EXPECT_TRUE(lost);
    EXPECT_EQ(received_, std::vector<std::string>{"welcome"});
}

// Bob's client restarts with a new name before Alice times him out, so only
// his peer info carries it.
TEST_F(GroupLossless, ReportsANameChangedWhileAway)
{
    watch_bob();

    // Alice must not hear him leave.
    drop_ = [&](const tox::test::Packet &p) { return ip_equal(&p.to.ip, &alice_node_->ip); };
    ASSERT_TRUE(tox_group_disconnect(bob_.get(), bob_group_, nullptr));
    const uint8_t new_name[] = "bobby";
    Tox_Err_Group_Self_Name_Set err;
    tox_group_self_set_name(bob_.get(), bob_group_, new_name, sizeof(new_name) - 1, &err);
    ASSERT_TRUE(
        err == TOX_ERR_GROUP_SELF_NAME_SET_OK || err == TOX_ERR_GROUP_SELF_NAME_SET_FAIL_SEND);
    run_for(1000);

    drop_ = nullptr;
    // Joining a group we're already in reconnects to it (the name is ignored).
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(bob_.get(), bob_group_, chat_id, nullptr));
    Tox_Err_Group_Join join_err;
    tox_group_join(bob_.get(), chat_id, new_name, sizeof(new_name) - 1, nullptr, 0, &join_err);
    ASSERT_EQ(join_err, TOX_ERR_GROUP_JOIN_OK);
    run_until([&]() { return bob_name_ == "bobby"; }, 30000);

    EXPECT_EQ(bob_name_, "bobby");
    // Alice still had him as a member.
    EXPECT_EQ(bob_joins_, 0);
}

class GroupConnection : public ::testing::Test {
protected:
    void SetUp() override
    {
        ASSERT_NE(log_, nullptr);
        ASSERT_NE(mono_time_, nullptr);

        chat_->log = log_;
        chat_->mem = mem_;
        chat_->secure_mem = mem_;
        chat_->rng = os_random();
        chat_->mono_time = mono_time_;

        gconn_.session_keys
            = static_cast<GC_Session_Keys *>(mem_alloc(mem_, sizeof(GC_Session_Keys)));
        ASSERT_NE(gconn_.session_keys, nullptr);
    }

    void TearDown() override
    {
        gcc_peer_cleanup(mem_, mem_, &gconn_);
        mono_time_free(mem_, mono_time_);
        logger_kill(log_);
    }

    int send(const std::uint8_t *data, std::uint16_t length)
    {
        return gcc_send_lossless_packet(chat_.get(), &gconn_, data, length, GP_BROADCAST);
    }

    const Memory *mem_ = os_memory();
    Logger *log_ = logger_new(mem_);
    Mono_Time *mono_time_ = mono_time_new(mem_, nullptr, nullptr);
    std::unique_ptr<GC_Chat> chat_ = std::make_unique<GC_Chat>();
    GC_Connection gconn_{};
};

TEST_F(GroupConnection, HandlesPacketsBeforeItHasMessageArrays)
{
    const GC_Session session{};

    EXPECT_TRUE(gcc_handle_ack(log_, mem_, &gconn_, 1));
    gcc_resend_packets(chat_.get(), &gconn_);
    gcc_check_recv_array(&session, chat_.get(), &gconn_, 0, nullptr);
    // The end of a fragmented message we got nothing of.
    EXPECT_EQ(gcc_handle_packet_fragment(
                  &session, chat_.get(), 0, &gconn_, nullptr, 0, GP_FRAGMENT, 1, nullptr),
        -1);
    EXPECT_EQ(gcc_handle_received_message(
                  log_, mem_, mono_time_, &gconn_, nullptr, 0, GP_BROADCAST, 1, false),
        2);

    EXPECT_EQ(gconn_.send_array, nullptr);
    EXPECT_EQ(gconn_.recv_array, nullptr);
}

TEST_F(GroupConnection, StoresAMessageThatCameTooEarly)
{
    const std::uint8_t data[1] = {0};
    EXPECT_EQ(gcc_handle_received_message(
                  log_, mem_, mono_time_, &gconn_, data, sizeof(data), GP_BROADCAST, 2, false),
        1);
    ASSERT_NE(gconn_.recv_array, nullptr);
    EXPECT_EQ(gconn_.recv_array[gcc_get_array_index(2)].message_id, 2);
}

// The send array keeps one slot free to tell a full array from an empty one,
// also when its oldest entry is in the first slot.
TEST_F(GroupConnection, SendArrayIsFullWhenOldestEntryIsInFirstSlot)
{
    gcc_set_send_message_id(mem_, &gconn_, 0);

    const std::uint8_t data[1] = {0};
    for (int i = 0; i < GCC_BUFFER_SIZE - 1; ++i) {
        ASSERT_EQ(send(data, sizeof(data)), 0);
    }
    EXPECT_EQ(send(data, sizeof(data)), -1);
}

// A new handshake starts the message ids over. A message the old session never
// got acked doesn't keep the new session from sending under the same id.
TEST_F(GroupConnection, NewHandshakeCanReuseTheOldSessionsIds)
{
    gcc_set_send_message_id(mem_, &gconn_, 2);

    const std::uint8_t data[1] = {0};
    ASSERT_EQ(send(data, sizeof(data)), 0);

    gcc_set_send_message_id(mem_, &gconn_, 2);
    EXPECT_EQ(send(data, sizeof(data)), 0);
}

// A message whose fragments don't all fit gives their ids back, also once the
// ids no longer fit in 16 bits.
TEST_F(GroupConnection, FragmentsThatDontFitGiveBackTheirIds)
{
    gcc_set_send_message_id(mem_, &gconn_, UINT16_MAX + 10);

    // Two slots stay free, for the first two fragments.
    const std::uint8_t data[1] = {0};
    for (int i = 0; i < GCC_BUFFER_SIZE - 3; ++i) {
        ASSERT_EQ(send(data, sizeof(data)), 0);
    }
    const std::uint64_t next_id = gconn_.send_message_id;

    const std::vector<std::uint8_t> message(3 * MAX_GC_PACKET_CHUNK_SIZE);
    EXPECT_FALSE(gcc_send_lossless_packet_fragments(
        chat_.get(), &gconn_, message.data(), message.size(), GP_BROADCAST));
    EXPECT_EQ(gconn_.send_message_id, next_id);
}

}  // namespace
