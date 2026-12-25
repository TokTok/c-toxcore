#include "toxav.h"

#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <thread>

#include "../testing/support/public/simulation.hh"
#include "../testing/support/public/tox_network.hh"
#include "../toxcore/tox.h"
#include "../toxcore/tox_options.h"

namespace {

TEST(ToxAV, OneSessionPerTox)
{
    Tox *tox = tox_new(nullptr, nullptr);
    ASSERT_NE(tox, nullptr);

    ToxAV *av = toxav_new(tox, nullptr);
    ASSERT_NE(av, nullptr);

    Toxav_Err_New err;
    EXPECT_EQ(toxav_new(tox, &err), nullptr);
    EXPECT_EQ(err, TOXAV_ERR_NEW_MULTIPLE);

    // Once the first one is gone, a new one can take its place.
    toxav_kill(av);
    av = toxav_new(tox, &err);
    EXPECT_NE(av, nullptr);
    EXPECT_EQ(err, TOXAV_ERR_NEW_OK);

    toxav_kill(av);
    tox_kill(tox);
}

TEST(ToxAV, NullArgumentsGetTheirDocumentedErrors)
{
    Toxav_Err_New new_err;
    EXPECT_EQ(toxav_new(nullptr, &new_err), nullptr);
    EXPECT_EQ(new_err, TOXAV_ERR_NEW_NULL);

    Tox *tox = tox_new(nullptr, nullptr);
    ASSERT_NE(tox, nullptr);
    ToxAV *av = toxav_new(tox, nullptr);
    ASSERT_NE(av, nullptr);

    const std::uint8_t plane[4] = {0};
    Toxav_Err_Send_Frame frame_err;
    EXPECT_FALSE(toxav_audio_send_frame(av, 0, nullptr, 960, 1, 48000, &frame_err));
    EXPECT_EQ(frame_err, TOXAV_ERR_SEND_FRAME_NULL);
    EXPECT_FALSE(toxav_video_send_frame(av, 0, 2, 2, nullptr, plane, plane, &frame_err));
    EXPECT_EQ(frame_err, TOXAV_ERR_SEND_FRAME_NULL);
    EXPECT_FALSE(toxav_video_send_frame(av, 0, 2, 2, plane, nullptr, plane, &frame_err));
    EXPECT_EQ(frame_err, TOXAV_ERR_SEND_FRAME_NULL);
    EXPECT_FALSE(toxav_video_send_frame(av, 0, 2, 2, plane, plane, nullptr, &frame_err));
    EXPECT_EQ(frame_err, TOXAV_ERR_SEND_FRAME_NULL);

    toxav_kill(av);
    tox_kill(tox);
}

TEST(ToxAV, KillTakesNull) { toxav_kill(nullptr); }

// Most clients run `toxav_iterate` in its own thread.
TEST(ToxAV, EndsRingingCallsWhileAnotherThreadIterates)
{
    const std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_experimental_thread_safety(opts.get(), true);

    tox::test::Simulation sim{1};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox(opts.get());
    const auto bob = bob_node->create_tox(opts.get());
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));
    const std::unique_ptr<ToxAV, decltype(&toxav_kill)> alice_av(
        toxav_new(alice.get(), nullptr), toxav_kill);
    const std::unique_ptr<ToxAV, decltype(&toxav_kill)> bob_av(
        toxav_new(bob.get(), nullptr), toxav_kill);

    int calls = 0;
    int ends = 0;
    toxav_callback_call(
        bob_av.get(),
        [](ToxAV *, std::uint32_t, bool, bool, void *user_data) {
            ++*static_cast<int *>(user_data);
        },
        &calls);
    toxav_callback_call_state(
        bob_av.get(),
        [](ToxAV *, std::uint32_t, std::uint32_t, void *user_data) {
            ++*static_cast<int *>(user_data);
        },
        &ends);
    const auto run_until = [&](const int &count, int expected) {
        sim.run_until(
            [&]() {
                tox_iterate(alice.get(), nullptr);
                tox_iterate(bob.get(), nullptr);
                return count == expected;
            },
            5000);
    };

    std::atomic<bool> stop{false};
    std::thread av_thread([&]() {
        while (!stop) {
            toxav_iterate(bob_av.get());
        }
    });
    for (int i = 1; i <= 100; ++i) {
        EXPECT_TRUE(toxav_call(alice_av.get(), 0, 48, 0, nullptr));
        run_until(calls, i);
        EXPECT_TRUE(toxav_call_control(alice_av.get(), 0, TOXAV_CALL_CONTROL_CANCEL, nullptr));
        run_until(ends, i);
    }
    stop = true;
    av_thread.join();
    EXPECT_EQ(calls, 100);
    EXPECT_EQ(ends, 100);
}

}  // namespace
