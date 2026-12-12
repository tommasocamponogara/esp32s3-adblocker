#pragma once

#include "blocklist_engine.h"
#include "config_store.h"
#include "net_manager.h"
#include "updater.h"

class WebServer {
public:
    WebServer(ConfigStore& cfg_store, BlocklistEngine& engine, NetManager& net, Updater& updater);
    bool start();

private:
    ConfigStore& cfg_store_;
    BlocklistEngine& engine_;
    NetManager& net_;
    Updater& updater_;
    void* server_handle_ = nullptr;
};
