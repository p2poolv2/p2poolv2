// Convert Bitcoin compact target (bits) to work.
// Work = 2^256 / (target + 1) where target is decoded from the compact format.
function updateTitleWithHeight(height, tipHash) {
    if (height != null) {
        var tip = tipHash ? tipHash.substring(0, 3) : "";
        var label = tip ? height + " \u00b7 " + tip : "" + height;
        document.title = label + "\u00b7 P2Poolv2 Dashboard";
    }
}

function workFromBits(bits) {
    var exponent = bits >> 24;
    var mantissa = BigInt(bits & 0x7fffff);
    var shift = 8 * (exponent - 3);
    var target =
        shift >= 0 ? mantissa << BigInt(shift) : mantissa >> BigInt(-shift);
    var two256 = 1n << 256n;
    return two256 / (target + 1n);
}

// Convert Bitcoin compact target (bits) to difficulty.
// Difficulty = target_at_difficulty_1 / target_from_bits
// where target_at_difficulty_1 = 0x00000000FFFF << 208 (the "pool difficulty 1" target).
function difficultyFromBits(bits) {
    var exponent = bits >> 24;
    var mantissa = BigInt(bits & 0x7fffff);
    var shift = 8 * (exponent - 3);
    var target =
        shift >= 0 ? mantissa << BigInt(shift) : mantissa >> BigInt(-shift);
    if (target === 0n) return "0";
    var diff1Target = 0xffffn << 208n;
    var difficulty = diff1Target / target;
    return formatDifficulty(Number(difficulty));
}

function formatDifficulty(value) {
    var suffixes = ["", "K", "M", "G", "T", "P", "E"];
    if (value < 10000) return value.toLocaleString();
    var tier = 0;
    var scaled = value;
    while (scaled >= 1000 && tier < suffixes.length - 1) {
        scaled = scaled / 1000;
        tier = tier + 1;
    }
    var formatted =
        scaled >= 100
            ? scaled.toFixed(0)
            : scaled >= 10
              ? scaled.toFixed(1)
              : scaled.toFixed(2);
    return formatted + suffixes[tier];
}

function formatHashrate(hashesPerSecond) {
    var units = ["H/s", "KH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s", "ZH/s"];
    var tier = 0;
    var scaled = hashesPerSecond;
    while (scaled >= 1000 && tier < units.length - 1) {
        scaled = scaled / 1000;
        tier = tier + 1;
    }
    var formatted =
        scaled >= 100
            ? scaled.toFixed(0)
            : scaled >= 10
              ? scaled.toFixed(1)
              : scaled.toFixed(2);
    return formatted + " " + units[tier];
}

// Number of share intervals the hashrate estimate spans, as the dashboard's
// "100-block Hashrate" label states. The window holds one more share than
// this, since the oldest share only marks its start.
var HASHRATE_WINDOW_INTERVALS = 100;

// Target seconds between shares. Mirrors IDEAL_BLOCK_TIME in
// p2poolv2_lib/src/sim_overrides.rs; sim builds may override it there.
var TARGET_SHARE_INTERVAL_SECONDS = 10;

// Block explorer base URLs keyed by the bitcoind chain name reported by
// /found_blocks. Chains without a public explorer are left out.
var EXPLORER_BASE_URLS = {
    main: "https://mempool.space",
    test: "https://mempool.space/testnet",
    testnet4: "https://mempool.space/testnet4",
    signet: "https://mempool.space/signet",
    testnet5: "https://rbitcoin.space/testnet5",
};

// How often to refresh the found blocks list, in milliseconds.
var FOUND_BLOCKS_REFRESH_INTERVAL_MS = 60000;

function dashboard() {
    return {
        menuOpen: false,
        username: "",
        password: "",
        error: "",
        loading: false,
        checking: true,
        authenticated: false,
        credentials: "",
        chainInfo: null,
        chainError: "",
        shares: [],
        sharesError: "",
        sharesPage: 0,
        sharesPerPage: 10,
        foundBlocks: [],
        foundBlocksTotal: 0,
        foundBlocksTotalCapped: false,
        foundBlocksNetwork: "",
        foundBlocksError: "",
        foundBlocksTimer: null,
        selectedShare: null,
        selectedUncle: null,
        websocket: null,
        wsConnected: false,

        async init() {
            try {
                var response = await fetch("/chain_info");
                if (response.ok) {
                    this.chainInfo = await response.json();
                    updateTitleWithHeight(
                        this.chainInfo.chain_tip_height,
                        this.chainInfo.chain_tip_blockhash,
                    );
                    this.authenticated = true;
                    this.checking = false;
                    this.fetchShares();
                    this.startFoundBlocksRefresh();
                    this.connectWebSocket();
                    return;
                }
            } catch (err) {
                this.error = "Connection failed: " + err.message;
            }
            this.checking = false;
        },

        async login() {
            this.error = "";
            this.loading = true;
            this.credentials = btoa(this.username + ":" + this.password);

            try {
                const response = await fetch("/chain_info", {
                    headers: { Authorization: "Basic " + this.credentials },
                });

                if (!response.ok) {
                    if (response.status === 401) {
                        this.error = "Invalid username or password.";
                    } else {
                        this.error = "Server error: " + response.status;
                    }
                    this.credentials = "";
                    this.loading = false;
                    return;
                }

                this.chainInfo = await response.json();
                updateTitleWithHeight(
                    this.chainInfo.chain_tip_height,
                    this.chainInfo.chain_tip_blockhash,
                );
                this.authenticated = true;
                this.password = "";
                this.fetchShares();
                this.startFoundBlocksRefresh();
                this.connectWebSocket();
            } catch (err) {
                this.error = "Connection failed: " + err.message;
                this.credentials = "";
            }

            this.loading = false;
        },

        connectWebSocket() {
            var protocol =
                window.location.protocol === "https:" ? "wss:" : "ws:";
            var token = encodeURIComponent(this.credentials);
            var url =
                protocol + "//" + window.location.host + "/ws?token=" + token;

            this.websocket = new WebSocket(url);

            this.websocket.onopen = () => {
                this.wsConnected = true;
                this.websocket.send(
                    JSON.stringify({ action: "subscribe", topic: "shares" }),
                );
            };

            this.websocket.onmessage = (event) => {
                var message = JSON.parse(event.data);
                this.handleWsMessage(message);
            };

            this.websocket.onclose = () => {
                this.wsConnected = false;
            };

            this.websocket.onerror = () => {
                this.wsConnected = false;
                this.chainError = "WebSocket connection failed.";
            };
        },

        handleWsMessage(message) {
            if (message.topic === "Share") {
                var share = message.data;
                this.shares.unshift(share);
                if (this.shares.length > 1000) {
                    this.shares.length = 1000;
                }
                if (this.chainInfo) {
                    this.chainInfo.chain_tip_height = share.height;
                    this.chainInfo.chain_tip_blockhash = share.blockhash;
                    updateTitleWithHeight(share.height, share.blockhash);
                    var work = workFromBits(share.bits);
                    var currentWork = BigInt(this.chainInfo.total_work);
                    this.chainInfo.total_work =
                        "0x" +
                        (currentWork + work).toString(16).padStart(64, "0");
                }
            }
        },

        get pagedShares() {
            var start = this.sharesPage * this.sharesPerPage;
            var page = this.shares.slice(start, start + this.sharesPerPage);
            var rows = [];
            for (var idx = 0; idx < page.length; idx++) {
                var share = page[idx];
                rows.push({ share: share, isUncle: false });
                for (
                    var uncleIdx = 0;
                    uncleIdx < share.uncles.length;
                    uncleIdx++
                ) {
                    rows.push({ share: share.uncles[uncleIdx], isUncle: true });
                }
            }
            return rows;
        },

        // The most recent confirmed shares, highest first, that the hashrate
        // estimate spans.
        get hashrateWindowShares() {
            var sorted = this.shares.slice().sort((left, right) => {
                return right.height - left.height;
            });
            return sorted.slice(0, HASHRATE_WINDOW_INTERVALS + 1);
        },

        // Sharechain hashrate in hashes per second, estimated as the work
        // mined over the window divided by the time it spans. Chain work
        // credits uncles, so their work counts too. The oldest share only
        // marks the start of the window: its own work and its uncles' work
        // were mined before it. Returns null until the full window is loaded,
        // so the estimate always spans HASHRATE_WINDOW_INTERVALS, or when
        // the timestamps span no time.
        get sharechainHashrate() {
            var window = this.hashrateWindowShares;
            if (window.length < HASHRATE_WINDOW_INTERVALS + 1) return null;
            var newest = window[0];
            var oldest = window[window.length - 1];
            var elapsedSeconds = newest.timestamp - oldest.timestamp;
            if (elapsedSeconds <= 0) return null;
            var totalWork = 0n;
            for (var index = 0; index < window.length - 1; index++) {
                var share = window[index];
                totalWork = totalWork + workFromBits(share.bits);
                for (
                    var uncleIndex = 0;
                    uncleIndex < share.uncles.length;
                    uncleIndex++
                ) {
                    totalWork =
                        totalWork + workFromBits(share.uncles[uncleIndex].bits);
                }
            }
            return Number(totalWork) / elapsedSeconds;
        },

        // Sharechain hashrate in hashes per second implied by the latest
        // share's difficulty: the work of one share at that difficulty,
        // mined once per target share interval. Returns null when there
        // are no shares.
        get tipDifficultyHashrate() {
            var window = this.hashrateWindowShares;
            if (window.length === 0) return null;
            var work = workFromBits(window[0].bits);
            return Number(work) / TARGET_SHARE_INTERVAL_SECONDS;
        },

        get totalSharesPages() {
            return Math.max(
                1,
                Math.ceil(this.shares.length / this.sharesPerPage),
            );
        },

        previousSharesPage() {
            if (this.sharesPage > 0) {
                this.sharesPage = this.sharesPage - 1;
            }
        },

        nextSharesPage() {
            if (this.sharesPage < this.totalSharesPages - 1) {
                this.sharesPage = this.sharesPage + 1;
            }
        },

        selectShare(share) {
            this.selectedShare = share;
        },

        selectUncle(uncle) {
            this.selectedUncle = uncle;
        },

        async fetchChainInfo() {
            this.chainError = "";

            try {
                var response = await fetch("/chain_info", {
                    headers: { Authorization: "Basic " + this.credentials },
                });

                if (!response.ok) {
                    if (response.status === 401) {
                        this.authenticated = false;
                        this.credentials = "";
                        this.error = "Session expired. Please login again.";
                        this.closeWebSocket();
                        this.stopFoundBlocksRefresh();
                        return;
                    }
                    this.chainError =
                        "Failed to fetch chain info: " + response.status;
                    return;
                }

                this.chainInfo = await response.json();
                updateTitleWithHeight(
                    this.chainInfo.chain_tip_height,
                    this.chainInfo.chain_tip_blockhash,
                );
            } catch (err) {
                this.chainError = "Connection failed: " + err.message;
            }
        },

        async fetchShares() {
            this.sharesError = "";

            try {
                var response = await fetch("/shares?num=" + (HASHRATE_WINDOW_INTERVALS + 1), {
                    headers: { Authorization: "Basic " + this.credentials },
                });

                if (!response.ok) {
                    this.sharesError =
                        "Failed to fetch shares: " + response.status;
                    return;
                }

                var data = await response.json();
                this.shares = data.shares;
            } catch (err) {
                this.sharesError = "Connection failed: " + err.message;
            }
        },

        startFoundBlocksRefresh() {
            this.stopFoundBlocksRefresh();
            this.fetchFoundBlocks();
            this.foundBlocksTimer = setInterval(
                () => this.fetchFoundBlocks(),
                FOUND_BLOCKS_REFRESH_INTERVAL_MS,
            );
        },

        stopFoundBlocksRefresh() {
            if (this.foundBlocksTimer) {
                clearInterval(this.foundBlocksTimer);
                this.foundBlocksTimer = null;
            }
        },

        async fetchFoundBlocks() {
            //* A response that arrives after logout or a re-login belongs to
            //* a finished session, so it must not repopulate the list.
            var requestCredentials = this.credentials;
            var isStale = () =>
                !this.authenticated || this.credentials !== requestCredentials;

            try {
                var response = await fetch("/found_blocks?num=20", {
                    headers: { Authorization: "Basic " + requestCredentials },
                });

                if (isStale()) return;

                if (!response.ok) {
                    if (response.status === 401) {
                        this.authenticated = false;
                        this.credentials = "";
                        this.error = "Session expired. Please login again.";
                        this.closeWebSocket();
                        this.stopFoundBlocksRefresh();
                        return;
                    }
                    this.foundBlocksError =
                        "Failed to fetch found blocks: " + response.status;
                    return;
                }

                var data = await response.json();
                if (isStale()) return;
                this.foundBlocks = data.found_blocks;
                this.foundBlocksTotal = data.total;
                this.foundBlocksTotalCapped = data.total_capped;
                this.foundBlocksNetwork = data.network;
                this.foundBlocksError = "";
            } catch (err) {
                if (isStale()) return;
                this.foundBlocksError = "Connection failed: " + err.message;
            }
        },

        explorerBlockUrl(blockhash) {
            var base = EXPLORER_BASE_URLS[this.foundBlocksNetwork];
            if (!base) return "";
            return base + "/block/" + blockhash;
        },

        // Bitcoin blockhashes start with a long run of zeros, so show the
        // head and the tail to keep blocks distinguishable.
        formatBlockhash(hash) {
            if (!hash) return "N/A";
            if (hash.length <= 20) return hash;
            return hash.substring(0, 8) + "..." + hash.slice(-8);
        },

        formatHash(hash) {
            if (!hash) return "N/A";
            if (hash.length <= 12) return hash;
            return hash.substring(0, 10);
        },

        // Addresses are truncated head and tail rather than head only. A
        // p2pool address spends its first 8 characters on the "sp2pool1"
        // human readable part, so a leading slice alone would render every
        // miner on a network identically.
        formatAddress(address) {
            if (!address) return "N/A";
            if (address.length <= 20) return address;
            return address.substring(0, 10) + "..." + address.slice(-6);
        },

        formatTimestamp(timestamp) {
            if (!timestamp) return "N/A";
            return new Date(timestamp * 1000).toLocaleString();
        },

        closeWebSocket() {
            if (this.websocket) {
                this.websocket.onclose = null;
                this.websocket.close();
                this.websocket = null;
                this.wsConnected = false;
            }
        },

        logout() {
            this.closeWebSocket();
            this.stopFoundBlocksRefresh();
            this.foundBlocks = [];
            this.foundBlocksTotal = 0;
            this.foundBlocksTotalCapped = false;
            this.foundBlocksNetwork = "";
            this.foundBlocksError = "";
            this.authenticated = false;
            this.credentials = "";
            this.chainInfo = null;
            this.shares = [];
            this.sharesError = "";
            this.selectedShare = null;
            this.selectedUncle = null;
            this.username = "";
            this.password = "";
            this.error = "";
            this.chainError = "";
        },
    };
}
