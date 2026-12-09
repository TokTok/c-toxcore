#include "simulation_manager.hh"

#include <algorithm>
#include <fstream>
#include <iostream>
#include <random>

#include "../../toxcore/tox_options.h"
#include "../../toxcore/tox_private.h"
#include "constants.hh"
#include "model_utils.hh"

namespace tox::netprof {

// --- SimulationManager Implementation ---

SimulationManager::SimulationManager(uint64_t seed, bool verbose)
    : seed_(seed)
    , sim_(seed)
    , verbose_(verbose)
{
    if (verbose_) {
        sim_.net().set_verbose(true);
    }

    sim_.net().add_observer([this](const tox::test::Packet &p) {
        total_packets_sent_++;
        total_bytes_sent_ += p.data.size();
    });
}
SimulationManager::~SimulationManager() = default;

void SimulationManager::step(uint64_t ms)
{
    sim_.run_until([] { return false; }, ms);
}

uint64_t SimulationManager::get_virtual_time_ms() const { return sim_.clock().current_time_ms(); }

/**
 * @brief Bootstrap `node` from `other`, also as a TCP relay. Returns false if
 * `other` has no socket yet.
 */
static bool bootstrap_from(NodeWrapper &node, NodeWrapper &other)
{
    auto *socket = other.node().get_primary_socket();
    if (socket == nullptr) {
        return false;
    }
    Ip_Ntoa ip_str;
    net_ip_ntoa(&other.node().ip, &ip_str);
    node.runner().execute([dht_id = other.get_dht_id(), port = socket->local_port(),
                              ip = std::string(ip_str.buf)](Tox *t) {
        tox_bootstrap(t, ip.c_str(), port, dht_id.data(), nullptr);
        tox_add_tcp_relay(t, ip.c_str(), port, dht_id.data(), nullptr);
    });
    return true;
}

std::shared_ptr<NodeWrapper> SimulationManager::add_node(
    std::string name, float x, float y, bool tcp_only)
{
    std::lock_guard<std::recursive_mutex> lock(nodes_mutex_);

    // Find unique ID (starting at 1)
    uint32_t id = 1;
    while (std::any_of(
        nodes_.begin(), nodes_.end(), [id](const auto &node) { return node->id() == id; })) {
        id++;
    }

    auto wrapper
        = std::make_shared<NodeWrapper>(sim_, id, std::move(name), verbose_, x, y, tcp_only);
    auto ptr = wrapper;

    // Bootstrap against up to 4 other nodes
    std::vector<std::shared_ptr<NodeWrapper>> others = nodes_;
    std::mt19937 g(seed_ + nodes_.size());
    std::shuffle(others.begin(), others.end(), g);

    int count = 0;
    for (const auto &other : others) {
        if (count >= kMaxBootstrapNodes)
            break;
        if (bootstrap_from(*ptr, *other)) {
            count++;
        }
    }

    dht_id_to_node_[ptr->get_dht_id()] = ptr;
    nodes_.push_back(std::move(wrapper));

    return ptr;
}

void SimulationManager::remove_node(uint32_t id)
{
    std::lock_guard<std::recursive_mutex> lock(nodes_mutex_);
    for (auto it = nodes_.begin(); it != nodes_.end(); ++it) {
        if ((*it)->id() == id) {
            dht_id_to_node_.erase((*it)->get_dht_id());
            nodes_.erase(it);

            // Remove connections involving this node
            connections_.erase(
                std::remove_if(connections_.begin(), connections_.end(),
                    [id](const ConnectionIntent &c) { return c.node_a == id || c.node_b == id; }),
                connections_.end());
            return;
        }
    }
}

std::shared_ptr<NodeWrapper> SimulationManager::get_node(uint32_t id)
{
    std::lock_guard<std::recursive_mutex> lock(nodes_mutex_);
    const auto it
        = std::ranges::find_if(nodes_, [id](const auto &node) { return node->id() == id; });
    return it == nodes_.end() ? nullptr : *it;
}

std::shared_ptr<NodeWrapper> SimulationManager::get_node_by_name(const std::string &name) const
{
    std::lock_guard<std::recursive_mutex> lock(nodes_mutex_);
    const auto it = std::ranges::find_if(
        nodes_, [&name](const auto &node) { return case_insensitive_equal(node->name(), name); });
    return it == nodes_.end() ? nullptr : *it;
}

std::shared_ptr<NodeWrapper> SimulationManager::get_node_by_dht_id(const uint8_t *dht_id)
{
    std::lock_guard<std::recursive_mutex> lock(nodes_mutex_);
    std::vector<uint8_t> key(dht_id, dht_id + TOX_PUBLIC_KEY_SIZE);
    auto it = dht_id_to_node_.find(key);
    if (it != dht_id_to_node_.end()) {
        return it->second;
    }
    return nullptr;
}

std::vector<std::shared_ptr<NodeWrapper>> SimulationManager::get_nodes() const
{
    std::lock_guard<std::recursive_mutex> lock(nodes_mutex_);
    return nodes_;
}

bool SimulationManager::connect_nodes(uint32_t id_a, uint32_t id_b, bool tcp_only)
{
    std::lock_guard<std::recursive_mutex> lock(nodes_mutex_);
    const auto node_a = get_node(id_a);
    const auto node_b = get_node(id_b);
    if (!node_a || !node_b)
        return false;

    // Record intent
    connections_.push_back({id_a, id_b, tcp_only});

    // Make them friends of each other, and bootstrap A from B.
    const auto address_of = [](NodeWrapper &node) {
        return node.runner().invoke([](Tox *t) {
            std::vector<uint8_t> address(TOX_ADDRESS_SIZE);
            tox_self_get_address(t, address.data());
            return address;
        });
    };
    node_a->runner().execute([address = address_of(*node_b)](
                                 Tox *t) { tox_friend_add_norequest(t, address.data(), nullptr); });
    node_b->runner().execute([address = address_of(*node_a)](
                                 Tox *t) { tox_friend_add_norequest(t, address.data(), nullptr); });
    bootstrap_from(*node_a, *node_b);

    return true;
}

bool SimulationManager::disconnect_nodes(uint32_t id_a, uint32_t id_b)
{
    std::lock_guard<std::recursive_mutex> lock(nodes_mutex_);
    const auto node_a = get_node(id_a);
    const auto node_b = get_node(id_b);
    if (!node_a || !node_b)
        return false;

    // Remove them from each other's friends.
    const auto unfriend = [](NodeWrapper &node, NodeWrapper &other) {
        auto pk = other.runner().invoke([](Tox *t) {
            std::vector<uint8_t> key(TOX_PUBLIC_KEY_SIZE);
            tox_self_get_public_key(t, key.data());
            return key;
        });
        node.runner().execute([pk](Tox *t) {
            uint32_t fn = tox_friend_by_public_key(t, pk.data(), nullptr);
            if (fn != UINT32_MAX) {
                tox_friend_delete(t, fn, nullptr);
            }
        });
    };
    unfriend(*node_a, *node_b);
    unfriend(*node_b, *node_a);

    // Update intent
    connections_.erase(std::remove_if(connections_.begin(), connections_.end(),
                           [id_a, id_b](const ConnectionIntent &c) {
                               return (c.node_a == id_a && c.node_b == id_b)
                                   || (c.node_a == id_b && c.node_b == id_a);
                           }),
        connections_.end());

    return true;
}

nlohmann::json SimulationManager::to_json() const
{
    nlohmann::json j;
    j["nodes"] = nlohmann::json::array();
    j["connections"] = nlohmann::json::array();

    std::lock_guard<std::recursive_mutex> lock(nodes_mutex_);
    for (const auto &nw : nodes_) {
        j["nodes"].push_back({
            {"id", nw->id()},
            {"name", nw->name()},
            {"pos", {nw->x(), nw->y()}},
            {"pinned", nw->is_pinned()},
        });
    }

    for (const auto &conn : connections_) {
        j["connections"].push_back({
            {"from", conn.node_a},
            {"to", conn.node_b},
            {"tcp", conn.tcp_only},
        });
    }

    return j;
}

void SimulationManager::from_json(const nlohmann::json &j)
{
    std::lock_guard<std::recursive_mutex> lock(nodes_mutex_);
    // Clear existing. Node destruction handles unregistration.
    nodes_.clear();
    dht_id_to_node_.clear();
    connections_.clear();

    if (j.contains("nodes")) {
        for (const auto &item : j["nodes"]) {
            float x = -1.0f;
            float y = -1.0f;
            if (item.contains("pos") && item["pos"].is_array() && item["pos"].size() == 2) {
                x = item["pos"][0].get<float>();
                y = item["pos"][1].get<float>();
            }
            auto n = add_node(item.value("name", "Unnamed"), x, y);
            n->set_pinned(item.value("pinned", false));
        }
    }

    if (j.contains("connections")) {
        for (const auto &item : j["connections"]) {
            connect_nodes(item.value("from", 0), item.value("to", 0), item.value("tcp", false));
        }
    }
}

void SimulationManager::save_to_file(const std::string &filename) const
{
    std::ofstream o(filename);
    o << std::setw(4) << to_json() << std::endl;
}

void SimulationManager::load_from_file(const std::string &filename)
{
    std::ifstream i(filename);
    if (i.is_open()) {
        nlohmann::json j;
        i >> j;
        from_json(j);
    }
}

}  // namespace tox::netprof
