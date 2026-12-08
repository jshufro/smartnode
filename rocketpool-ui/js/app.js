const COOKIE = {
  api: "rp_api_url",
  token: "rp_api_token",
  refresh: "rp_refresh_secs",
};

const DEFAULTS = {
  api: "http://localhost:8280",
  token: "",
  refresh: 30,
};

const ZERO_ADDR = "0x0000000000000000000000000000000000000000";

let refreshTimer = null;
let countdownTimer = null;
let nextRefreshAt = 0;
let inflight = null;

/* ---------------- cookies ---------------- */

function setCookie(name, value, days = 365) {
  const maxAge = days * 24 * 60 * 60;
  const secure = location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${encodeURIComponent(name)}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAge}; SameSite=Lax${secure}`;
}

function getCookie(name) {
  const key = encodeURIComponent(name) + "=";
  for (const part of document.cookie.split(";")) {
    const p = part.trim();
    if (p.startsWith(key)) {
      return decodeURIComponent(p.slice(key.length));
    }
  }
  return null;
}

function loadSettings() {
  if (getCookie(COOKIE.api) == null) saveSetting(COOKIE.api, DEFAULTS.api);
  if (getCookie(COOKIE.refresh) == null) saveSetting(COOKIE.refresh, DEFAULTS.refresh);

  const refreshRaw = getCookie(COOKIE.refresh);
  let refresh = DEFAULTS.refresh;
  if (refreshRaw != null && refreshRaw !== "") {
    const n = Number(refreshRaw);
    if (Number.isFinite(n) && n >= 5) refresh = Math.floor(n);
  }
  return {
    api: (getCookie(COOKIE.api) || DEFAULTS.api).replace(/\/+$/, ""),
    token: getCookie(COOKIE.token) ?? DEFAULTS.token,
    refresh,
  };
}

function saveSetting(key, value) {
  setCookie(key, String(value));
}

/* ---------------- formatting ---------------- */

function weiToEth(v, digits = 4) {
  if (v == null || v === "") return "—";
  try {
    const s = String(v);
    const neg = s.startsWith("-");
    const raw = neg ? s.slice(1) : s;
    if (!/^\d+$/.test(raw)) return s;
    const padded = raw.padStart(19, "0");
    const whole = padded.slice(0, -18).replace(/^0+(?=\d)/, "") || "0";
    const frac = padded.slice(-18).replace(/0+$/, "").slice(0, digits);
    const out = frac ? `${whole}.${frac}` : whole;
    return neg ? `-${out}` : out;
  } catch {
    return String(v);
  }
}

function fmtEth(v, digits = 4) {
  if (v == null || v === "") return "—";
  return `${weiToEth(v, digits)} ETH`;
}

function fmtRpl(v, digits = 4) {
  if (v == null || v === "") return "—";
  return `${weiToEth(v, digits)} RPL`;
}

function fmtNum(v) {
  if (v == null || v === "") return "—";
  if (typeof v === "number") return v.toLocaleString();
  if (typeof v === "string" && /^-?\d+$/.test(v)) {
    try {
      return BigInt(v).toLocaleString();
    } catch {
      return v;
    }
  }
  return String(v);
}

function fmtPct(v, alreadyFraction = true) {
  if (v == null || v === "") return "—";
  const n = Number(v);
  if (!Number.isFinite(n)) {
    // fixed-point 1e18 fraction
    if (typeof v === "string" && /^\d+$/.test(v)) {
      return `${(Number(weiToEth(v, 6)) * 100).toFixed(2)}%`;
    }
    return String(v);
  }
  const pct = alreadyFraction && n <= 1.5 ? n * 100 : n;
  return `${pct.toFixed(2)}%`;
}

function fmtBool(v) {
  return v ? "yes" : "no";
}

function shortAddr(a) {
  if (!a || a === ZERO_ADDR) return "—";
  const s = String(a);
  if (s.length < 12) return s;
  return `${s.slice(0, 6)}…${s.slice(-4)}`;
}

function shortHex(h, left = 10, right = 6) {
  if (!h) return "—";
  const s = typeof h === "string" ? h : bytesToHex(h);
  if (!s) return "—";
  if (s.length <= left + right + 1) return s;
  return `${s.slice(0, left)}…${s.slice(-right)}`;
}

function bytesToHex(v) {
  if (v == null) return "";
  if (typeof v === "string") {
    if (v.startsWith("0x") || v.startsWith("0X")) return v;
    // base64 from Go []byte
    try {
      const bin = atob(v);
      let hex = "0x";
      for (let i = 0; i < bin.length; i++) {
        hex += bin.charCodeAt(i).toString(16).padStart(2, "0");
      }
      return hex;
    } catch {
      return v;
    }
  }
  return String(v);
}

function fmtUnix(v) {
  if (v == null || v === "" || v === "0" || v === 0) return "—";
  const n = typeof v === "string" ? Number(v) : Number(v);
  if (!Number.isFinite(n) || n <= 0) return "—";
  // Go time.Duration is ns when marshaled as number; timestamps are seconds as big.Int strings
  if (n > 1e12) {
    // likely nanoseconds duration
    return fmtDurationNs(n);
  }
  const d = new Date(n * 1000);
  if (Number.isNaN(d.getTime())) return String(v);
  return d.toLocaleString();
}

function fmtDurationNs(ns) {
  const sec = Number(ns) / 1e9;
  if (!Number.isFinite(sec)) return String(ns);
  if (sec < 60) return `${sec.toFixed(0)}s`;
  if (sec < 3600) return `${(sec / 60).toFixed(1)}m`;
  if (sec < 86400) return `${(sec / 3600).toFixed(1)}h`;
  return `${(sec / 86400).toFixed(2)}d`;
}

function fmtDurationField(v) {
  if (v == null || v === "") return "—";
  if (typeof v === "number") return fmtDurationNs(v);
  if (typeof v === "string" && /^-?\d+$/.test(v)) return fmtDurationNs(Number(v));
  return String(v);
}

function fmtTime(v) {
  if (!v) return "—";
  const d = new Date(v);
  if (Number.isNaN(d.getTime()) || d.getTime() === 0) return "—";
  return d.toLocaleString();
}

function gweiToEth(gwei) {
  if (gwei == null) return "—";
  const n = Number(gwei);
  if (!Number.isFinite(n)) return String(gwei);
  return `${(n / 1e9).toFixed(4)} ETH`;
}

function fmtFarEpoch(v) {
  if (v == null || v === "") return "—";
  const s = String(v);
  if (s === "18446744073709551615" || s === "0xffffffffffffffff") return "∞";
  return fmtNum(v);
}

/* ---------------- DOM helpers ---------------- */

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "className") node.className = v;
    else if (k === "html") node.innerHTML = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v != null) node.setAttribute(k, v);
  }
  for (const c of children) {
    if (c == null || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

function kv(label, value, opts = {}) {
  const cls = ["kv"];
  if (opts.bool === true) cls.push("flag-true");
  if (opts.bool === false) cls.push("flag-false");
  const vCls = opts.mono ? "v mono" : "v";
  return el("div", { className: cls.join(" ") },
    el("span", { className: "k" }, label),
    el("span", { className: vCls, title: opts.title || String(value ?? "") }, value ?? "—"),
  );
}

function fillGrid(id, items) {
  const root = document.getElementById(id);
  root.replaceChildren();
  if (!items.length) {
    root.append(el("p", { className: "empty" }, "No data"));
    return;
  }
  for (const item of items) root.append(item);
}

function fillTable(tableId, headers, rows) {
  const table = document.getElementById(tableId);
  const thead = table.querySelector("thead");
  const tbody = table.querySelector("tbody");
  thead.replaceChildren(el("tr", {}, ...headers.map((h) => el("th", {}, h))));
  tbody.replaceChildren();
  if (!rows.length) {
    tbody.append(el("tr", {}, el("td", { colspan: String(headers.length), className: "empty" }, "None")));
    return;
  }
  for (const row of rows) {
    tbody.append(el("tr", {}, ...row.map((cell) => {
      if (cell instanceof Node) return el("td", {}, cell);
      return el("td", { className: typeof cell === "string" && cell.startsWith("0x") ? "mono" : "" }, cell);
    })));
  }
}

function badge(text, kind = "") {
  return el("span", { className: `badge ${kind}`.trim() }, text);
}

function minipoolStatusLabel(s) {
  const map = {
    0: "Initialized",
    1: "Prelaunch",
    2: "Staking",
    3: "Withdrawable",
    4: "Dissolved",
  };
  return map[s] ?? String(s);
}

function depositTypeLabel(t) {
  const map = {
    0: "None",
    1: "Full",
    2: "Half",
    3: "Empty",
    4: "Variable",
  };
  return map[t] ?? String(t);
}

/* ---------------- render ---------------- */

function renderHero(ns) {
  const node = ns.node_details?.[0];
  const lede = document.getElementById("hero-lede");
  lede.textContent = node?.node_address
    ? `Cached NetworkState for ${node.node_address}`
    : "Cached NetworkState for this node (from the Smartnode daemon).";

  const stats = document.getElementById("hero-stats");
  stats.replaceChildren();
  const items = [
    ["EL block", fmtNum(ns.el_block_number)],
    ["Beacon slot", fmtNum(ns.beacon_slot_number)],
    ["Rewards index", fmtNum(ns.network_details?.reward_index)],
    ["Saturn 2", fmtBool(ns.saturn2_deployed)],
    ["Minipools", fmtNum(ns.minipool_details?.length ?? 0)],
    ["Megapool vals", fmtNum(ns.megapool_validator_global_index?.length ?? 0)],
  ];
  for (const [k, v] of items) {
    stats.append(el("div", {}, el("dt", {}, k), el("dd", {}, v)));
  }
}

function renderNetwork(nd) {
  if (!nd) {
    fillGrid("network-grid", [el("p", { className: "empty" }, "No network_details")]);
    return;
  }
  const qc = nd.queue_capacity || {};
  const mrs = nd.MegapoolRevenueSplitSettings || nd.megapool_revenue_split_settings || {};
  const mra = nd.MegapoolRevenueSplitTimeWeightedAverages || nd.megapool_revenue_split_time_weighted_averages || {};

  fillGrid("network-grid", [
    kv("RPL price", `${weiToEth(nd.rpl_price, 6)} ETH/RPL`),
    kv("Node fee", fmtPct(nd.node_fee)),
    kv("ETH utilization", fmtPct(nd.eth_utilization_rate)),
    kv("rETH exchange rate", Number(nd.reth_exchange_rate).toFixed(6)),
    kv("Deposit pool", fmtEth(nd.deposit_pool_balance)),
    kv("Deposit pool excess", fmtEth(nd.deposit_pool_excess)),
    kv("Deposit pool user bal", fmtEth(nd.deposit_pool_user_balance)),
    kv("Queue length", fmtNum(nd.queue_length)),
    kv("Queue capacity total", fmtEth(qc.Total ?? qc.total)),
    kv("Queue capacity effective", fmtEth(qc.Effective ?? qc.effective)),
    kv("Staking ETH", fmtEth(nd.staking_eth_balance)),
    kv("Total ETH balance", fmtEth(nd.total_eth_balance)),
    kv("rETH balance", fmtEth(nd.reth_balance)),
    kv("Total rETH supply", fmtEth(nd.total_reth_supply)),
    kv("Total RPL stake", fmtRpl(nd.total_rpl_stake)),
    kv("Megapool staked RPL", fmtRpl(nd.total_network_megapool_staked_rpl)),
    kv("Legacy staked RPL", fmtRpl(nd.total_legacy_staked_rpl)),
    kv("RPL total supply", fmtRpl(nd.rpl_total_supply)),
    kv("RPL inflation interval", weiToEth(nd.rpl_inflation_interval_rate, 8)),
    kv("Smoothing pool", shortAddr(nd.smoothing_pool_address), { mono: true, title: nd.smoothing_pool_address }),
    kv("Smoothing pool bal", fmtEth(nd.smoothing_pool_balance)),
    kv("Pending RPL rewards", fmtRpl(nd.pending_rpl_rewards)),
    kv("Pending voter share", fmtRpl(nd.pending_voter_share)),
    kv("Pending voter share ETH", fmtEth(nd.pending_voter_share_eth)),
    kv("NO rewards %", fmtPct(nd.node_operator_rewards_percent, false)),
    kv("Trusted NO rewards %", fmtPct(nd.trusted_node_operator_rewards_percent, false)),
    kv("pDAO rewards %", fmtPct(nd.protocol_dao_rewards_percent, false)),
    kv("Min collateral", fmtPct(nd.min_collateral_fraction, false)),
    kv("Max collateral", fmtPct(nd.max_collateral_fraction, false)),
    kv("Min legacy RPL stake frac", fmtPct(nd.minimum_legacy_rpl_stake_fraction, false)),
    kv("Interval start", fmtTime(nd.interval_start)),
    kv("Interval duration", fmtDurationField(nd.interval_duration)),
    kv("Reward index", fmtNum(nd.reward_index)),
    kv("Prices block", fmtNum(nd.prices_block)),
    kv("Balances block", fmtNum(nd.balances_block)),
    kv("Latest reportable prices", fmtNum(nd.latest_reportable_prices_block)),
    kv("Latest reportable balances", fmtNum(nd.latest_reportable_balances_block)),
    kv("Prices submit freq", fmtNum(nd.prices_submission_frequency)),
    kv("Balances submit freq", fmtNum(nd.balances_submission_frequency)),
    kv("Submit prices", fmtBool(nd.submit_prices_enabled), { bool: !!nd.submit_prices_enabled }),
    kv("Submit balances", fmtBool(nd.submit_balances_enabled), { bool: !!nd.submit_balances_enabled }),
    kv("Scrub period", fmtDurationField(nd.scrub_period)),
    kv("Promotion scrub", fmtDurationField(nd.promotion_scrub_period)),
    kv("Bond reduction window start", fmtDurationField(nd.bond_reduction_window_start)),
    kv("Bond reduction window length", fmtDurationField(nd.bond_reduction_window_length)),
    kv("Minipool launch timeout", fmtDurationField(nd.minipool_launch_timeout)),
    kv("Reduced bond", fmtEth(nd.reduced_bond)),
    kv("MP NO commission share", fmtPct(mrs.NodeOperatorCommissionShare ?? mrs.node_operator_commission_share, false)),
    kv("MP NO commission adder", fmtPct(mrs.NodeOperatorCommissionAdder ?? mrs.node_operator_commission_adder, false)),
    kv("MP voter commission", fmtPct(mrs.VoterCommissionShare ?? mrs.voter_commission_share, false)),
    kv("MP pDAO commission", fmtPct(mrs.PdaoCommissionShare ?? mrs.pdao_commission_share, false)),
    kv("MP TW avg node share", fmtPct(mra.NodeShare ?? mra.node_share, false)),
    kv("MP TW avg voter share", fmtPct(mra.VoterShare ?? mra.voter_share, false)),
    kv("MP TW avg pDAO share", fmtPct(mra.PdaoShare ?? mra.pdao_share, false)),
  ]);
}

function renderNode(node) {
  if (!node) {
    fillGrid("node-grid", [el("p", { className: "empty" }, "No node_details")]);
    return;
  }
  fillGrid("node-grid", [
    kv("Address", node.node_address, { mono: true, title: node.node_address }),
    kv("Exists", fmtBool(node.exists), { bool: !!node.exists }),
    kv("Timezone", node.timezone_location || "—"),
    kv("Registered", fmtUnix(node.registration_time)),
    kv("Withdrawal", node.withdrawal_address, { mono: true, title: node.withdrawal_address }),
    kv("Pending withdrawal", node.pending_withdrawal_address === ZERO_ADDR ? "—" : node.pending_withdrawal_address, { mono: true }),
    kv("Fee distributor", node.fee_distributor_address, { mono: true, title: node.fee_distributor_address }),
    kv("Fee distributor init", fmtBool(node.fee_distributor_initialised), { bool: !!node.fee_distributor_initialised }),
    kv("Distributor balance", fmtEth(node.distributor_balance)),
    kv("Smoothing pool", fmtBool(node.smoothing_pool_registration_state), { bool: !!node.smoothing_pool_registration_state }),
    kv("SP changed", fmtUnix(node.smoothing_pool_registration_changed)),
    kv("Reward network", fmtNum(node.reward_network)),
    kv("ETH balance", fmtEth(node.balance_eth)),
    kv("rETH balance", fmtEth(node.balance_reth)),
    kv("RPL balance", fmtRpl(node.balance_rpl)),
    kv("Old RPL balance", fmtRpl(node.balance_old_rpl)),
    kv("Deposit credit", fmtEth(node.deposit_credit_balance)),
    kv("ETH borrowed", fmtEth(node.eth_borrowed)),
    kv("ETH borrowed limit", fmtEth(node.eth_borrowed_limit)),
    kv("Minipool ETH borrowed", fmtEth(node.minipool_eth_borrowed)),
    kv("Megapool ETH borrowed", fmtEth(node.megapool_eth_borrowed)),
    kv("ETH bonded", fmtEth(node.eth_bonded)),
    kv("Minipool ETH bonded", fmtEth(node.minipool_eth_bonded)),
    kv("Megapool ETH bonded", fmtEth(node.megapool_eth_bonded)),
    kv("Megapool staked RPL", fmtRpl(node.megapool_staked_rpl)),
    kv("Legacy staked RPL", fmtRpl(node.legacy_staked_rpl)),
    kv("Unstaking RPL", fmtRpl(node.unstaking_rpl)),
    kv("Locked RPL", fmtRpl(node.locked_rpl)),
    kv("Effective RPL stake", fmtRpl(node.effective_rpl_stake)),
    kv("Minimum RPL stake", fmtRpl(node.minimum_rpl_stake)),
    kv("Maximum RPL stake", fmtRpl(node.maximum_rpl_stake)),
    kv("Collateralisation ratio", weiToEth(node.collateralisation_ratio, 4)),
    kv("Minipool count", fmtNum(node.minipool_count)),
    kv("Megapool validator count", fmtNum(node.megapool_validator_count)),
    kv("Megapool deployed", fmtBool(node.megapool_deployed), { bool: !!node.megapool_deployed }),
    kv("Megapool address", node.megapool_address, { mono: true, title: node.megapool_address }),
  ]);
}

function renderMegapool(ns, node) {
  const map = ns.megapool_details || {};
  const addr = node?.megapool_address;
  const mp = addr && map[addr] ? map[addr] : Object.values(map)[0];
  if (!mp) {
    fillGrid("megapool-grid", [el("p", { className: "empty" }, "No megapool for this node")]);
    return;
  }
  fillGrid("megapool-grid", [
    kv("Address", mp.address, { mono: true, title: mp.address }),
    kv("Deployed", fmtBool(mp.deployed), { bool: !!mp.deployed }),
    kv("Delegate", mp.delegate, { mono: true, title: mp.delegate }),
    kv("Effective delegate", mp.effectiveDelegateAddress, { mono: true, title: mp.effectiveDelegateAddress }),
    kv("Use latest delegate", fmtBool(mp.useLatestDelegate), { bool: !!mp.useLatestDelegate }),
    kv("Delegate expired", fmtBool(mp.delegateExpired), { bool: !mp.delegateExpired }),
    kv("Delegate expiry", fmtNum(mp.delegateExpiry)),
    kv("Validators", fmtNum(mp.validatorCount)),
    kv("Active validators", fmtNum(mp.activeValidatorCount)),
    kv("Locked validators", fmtNum(mp.lockedValidatorCount)),
    kv("Node bond", fmtEth(mp.nodeBond)),
    kv("Node queued bond", fmtEth(mp.nodeQueuedBond)),
    kv("Bond requirement", fmtEth(mp.bondRequirement)),
    kv("User capital", fmtEth(mp.userCapital)),
    kv("Assigned value", fmtEth(mp.assignedValue)),
    kv("ETH balance", fmtEth(mp.ethBalance)),
    kv("Node debt", fmtEth(mp.nodeDebt)),
    kv("Refund value", fmtEth(mp.refundValue)),
    kv("Pending rewards", fmtEth(mp.pendingRewards)),
    kv("Last distribution", fmtUnix(mp.lastDistributionTime)),
    kv("Express tickets", fmtNum(mp.nodeExpressTicketCount)),
  ]);
}

function renderMinipools(list) {
  document.getElementById("minipool-count").textContent = `(${list?.length ?? 0})`;
  const rows = (list || []).map((mp) => [
    el("span", { className: "mono", title: mp.minipool_address }, shortAddr(mp.minipool_address)),
    badge(minipoolStatusLabel(mp.status ?? mp.status_raw), mp.status === 2 ? "ok" : mp.status === 4 ? "err" : "info"),
    depositTypeLabel(mp.deposit_type ?? mp.deposit_type_raw),
    fmtEth(mp.node_deposit_balance, 2),
    fmtEth(mp.user_deposit_balance, 2),
    fmtPct(mp.node_fee, false),
    fmtEth(mp.balance, 4),
    fmtBool(mp.finalised),
    fmtBool(mp.slashed),
    el("span", { className: "mono", title: bytesToHex(mp.pubkey) }, shortHex(bytesToHex(mp.pubkey), 10, 6)),
  ]);
  fillTable("minipool-table", [
    "Address", "Status", "Deposit", "Node bond", "User deposit", "Node fee", "Balance", "Finalised", "Slashed", "Pubkey",
  ], rows);
}

function mpValFlags(info) {
  const flags = [];
  if (info.staked) flags.push(badge("staked", "ok"));
  if (info.inQueue) flags.push(badge("queue", "info"));
  if (info.inPrestake) flags.push(badge("prestake", "warn"));
  if (info.exiting) flags.push(badge("exiting", "warn"));
  if (info.exited) flags.push(badge("exited", "info"));
  if (info.locked) flags.push(badge("locked", "warn"));
  if (info.dissolved) flags.push(badge("dissolved", "err"));
  if (info.expressUsed) flags.push(badge("express", "info"));
  return el("span", {}, ...flags);
}

function renderMegapoolValidators(list) {
  document.getElementById("mp-val-count").textContent = `(${list?.length ?? 0})`;
  const rows = (list || []).map((v) => {
    const info = v.ValidatorInfo || v.validatorInfo || {};
    const pubkey = bytesToHex(v.Pubkey || v.pubkey);
    return [
      fmtNum(v.ValidatorId ?? v.validatorId),
      el("span", { className: "mono", title: pubkey }, shortHex(pubkey, 12, 8)),
      mpValFlags(info),
      fmtNum(info.depositValue ?? info.DepositValue),
      fmtNum(info.lastRequestedBond ?? info.LastRequestedBond),
      fmtNum(info.lastRequestedValue ?? info.LastRequestedValue),
      fmtUnix(info.lastAssignmentTime ?? info.LastAssignmentTime),
      fmtNum(info.exitBalance ?? info.ExitBalance),
    ];
  });
  fillTable("mp-val-table", [
    "ID", "Pubkey", "Flags", "Deposit", "Last bond", "Last value", "Last assignment", "Exit bal",
  ], rows);
}

function renderBeaconValidators(ns) {
  const mini = Array.isArray(ns.validator_details) ? ns.validator_details : [];
  const mega = Array.isArray(ns.megapool_validator_details) ? ns.megapool_validator_details : [];
  const all = [
    ...mini.map((v) => ({ ...v, _src: "minipool" })),
    ...mega.map((v) => ({ ...v, _src: "megapool" })),
  ];
  document.getElementById("beacon-val-count").textContent = `(${all.length})`;
  const rows = all.map((v) => {
    const pubkey = bytesToHex(v.pubkey);
    const status = v.status || "—";
    let kind = "info";
    if (String(status).startsWith("active")) kind = "ok";
    if (String(status).includes("slash") || String(status).includes("exit")) kind = "warn";
    if (v.slashed) kind = "err";
    return [
      badge(v._src, "info"),
      el("span", { className: "mono", title: pubkey }, shortHex(pubkey, 12, 8)),
      v.index || "—",
      badge(status, kind),
      gweiToEth(v.balance),
      gweiToEth(v.effective_balance),
      fmtBool(v.slashed),
      fmtNum(v.activation_epoch),
      fmtFarEpoch(v.exit_epoch),
    ];
  });
  fillTable("beacon-val-table", [
    "Source", "Pubkey", "Index", "Status", "Balance", "Eff. bal", "Slashed", "Act. epoch", "Exit epoch",
  ], rows);
}

function renderOdao(list) {
  document.getElementById("odao-count").textContent = `(${list?.length ?? 0})`;
  const rows = (list || []).map((m) => [
    m.id || "—",
    el("span", { className: "mono", title: m.address }, shortAddr(m.address)),
    fmtBool(m.exists),
    fmtBool(m.isChallenged),
    fmtRpl(m.rplBondAmount),
    fmtTime(m.joinedTime),
    fmtTime(m.lastProposalTime),
    m.url ? el("a", { href: m.url, target: "_blank", rel: "noopener" }, "link") : "—",
  ]);
  fillTable("odao-table", [
    "ID", "Address", "Exists", "Challenged", "RPL bond", "Joined", "Last proposal", "URL",
  ], rows);
}

function renderPdao(list) {
  document.getElementById("pdao-count").textContent = `(${list?.length ?? 0})`;
  const rows = (list || []).map((p) => [
    fmtNum(p.id),
    badge(String(p.state ?? "—"), p.isExecuted ? "ok" : p.isVetoed || p.isDestroyed ? "err" : "info"),
    el("span", { className: "mono", title: p.proposerAddress }, shortAddr(p.proposerAddress)),
    p.message || "—",
    fmtTime(p.createdTime),
    fmtTime(p.phase1EndTime),
    fmtTime(p.expiryTime),
    fmtBool(p.isFinalized),
    fmtBool(p.isExecuted),
  ]);
  fillTable("pdao-table", [
    "ID", "State", "Proposer", "Message", "Created", "Phase 1 end", "Expiry", "Finalized", "Executed",
  ], rows);
}

function renderBeaconConfig(cfg) {
  if (!cfg) {
    fillGrid("beacon-grid", [el("p", { className: "empty" }, "No beacon_config")]);
    return;
  }
  fillGrid("beacon-grid", [
    kv("Genesis time", fmtUnix(cfg.genesis_time)),
    kv("Genesis epoch", fmtNum(cfg.genesis_epoch)),
    kv("Seconds / slot", fmtNum(cfg.seconds_per_slot)),
    kv("Slots / epoch", fmtNum(cfg.slots_per_epoch)),
    kv("Seconds / epoch", fmtNum(cfg.seconds_per_epoch)),
    kv("Epochs / sync committee", fmtNum(cfg.epochs_per_sync_committee_period)),
    kv("Shard committee period", fmtNum(cfg.shard_committee_period)),
    kv("Capella fork epoch", fmtNum(cfg.capella_fork_epoch)),
    kv("Gloas fork epoch", fmtNum(cfg.gloas_fork_epoch)),
    kv("Genesis fork version", cfg.genesis_fork_version, { mono: true }),
    kv("Genesis validators root", cfg.genesis_validators_root, { mono: true }),
  ]);
}

function renderAll(ns) {
  const node = ns.node_details?.[0];
  renderHero(ns);
  renderNetwork(ns.network_details);
  renderNode(node);
  renderMegapool(ns, node);
  renderMinipools(ns.minipool_details);
  renderMegapoolValidators(ns.megapool_validator_global_index);
  renderBeaconValidators(ns);
  renderOdao(ns.oracle_dao_member_details);
  renderPdao(ns.protocol_dao_proposal_details);
  renderBeaconConfig(ns.beacon_config);
}

/* ---------------- fetch / refresh ---------------- */

function setStatus(kind, text) {
  const pill = document.getElementById("status-pill");
  pill.className = `pill ${kind}`;
  pill.textContent = text;
}

function showError(msg) {
  const b = document.getElementById("error-banner");
  if (!msg) {
    b.classList.add("hidden");
    b.textContent = "";
    return;
  }
  b.classList.remove("hidden");
  b.textContent = msg;
}

async function fetchState() {
  const settings = loadSettings();
  if (inflight) return;
  setStatus("loading", "loading");
  showError("");

  const url = `${settings.api}/api/network/statefornode`;
  const headers = { Accept: "application/json" };
  if (settings.token) headers.Authorization = `Bearer ${settings.token}`;

  const controller = new AbortController();
  inflight = controller;
  try {
    const res = await fetch(url, { headers, signal: controller.signal });
    const text = await res.text();
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      throw new Error(`Non-JSON response (${res.status}): ${text.slice(0, 200)}`);
    }
    if (!res.ok || body.status === "error") {
      throw new Error(body.error || `HTTP ${res.status}`);
    }
    const ns = body.networkState;
    if (!ns) throw new Error("Response missing networkState");
    renderAll(ns);
    const now = new Date();
    document.getElementById("last-updated").textContent = `Updated ${now.toLocaleString()}`;
    setStatus("ok", "live");
  } catch (err) {
    if (err.name === "AbortError") return;
    console.error(err);
    showError(err.message || String(err));
    setStatus("err", "error");
  } finally {
    inflight = null;
    scheduleNext();
  }
}

function clearTimers() {
  if (refreshTimer) clearTimeout(refreshTimer);
  if (countdownTimer) clearInterval(countdownTimer);
  refreshTimer = null;
  countdownTimer = null;
}

function scheduleNext() {
  clearTimers();
  const { refresh } = loadSettings();
  nextRefreshAt = Date.now() + refresh * 1000;
  updateCountdown();
  countdownTimer = setInterval(updateCountdown, 1000);
  refreshTimer = setTimeout(() => {
    fetchState();
  }, refresh * 1000);
}

function updateCountdown() {
  const elNext = document.getElementById("next-refresh");
  const secs = Math.max(0, Math.ceil((nextRefreshAt - Date.now()) / 1000));
  elNext.textContent = `Next refresh in ${secs}s`;
}

/* ---------------- dialogs ---------------- */

function openDialog(id, fill) {
  const dlg = document.getElementById(id);
  fill?.();
  dlg.showModal();
}

function wireDialogs() {
  const dlgApi = document.getElementById("dlg-api");
  const dlgToken = document.getElementById("dlg-token");
  const dlgRefresh = document.getElementById("dlg-refresh");

  document.getElementById("btn-api").addEventListener("click", () => {
    openDialog("dlg-api", () => {
      document.getElementById("input-api").value = loadSettings().api;
    });
  });
  document.getElementById("btn-token").addEventListener("click", () => {
    openDialog("dlg-token", () => {
      document.getElementById("input-token").value = loadSettings().token;
      document.getElementById("input-token").type = "password";
      document.getElementById("show-token").checked = false;
    });
  });
  document.getElementById("btn-refresh-cfg").addEventListener("click", () => {
    openDialog("dlg-refresh", () => {
      document.getElementById("input-refresh").value = String(loadSettings().refresh);
    });
  });
  document.getElementById("btn-reload").addEventListener("click", () => fetchState());

  document.getElementById("show-token").addEventListener("change", (e) => {
    document.getElementById("input-token").type = e.target.checked ? "text" : "password";
  });

  document.getElementById("form-api").addEventListener("submit", (e) => {
    const submitter = e.submitter;
    if (submitter?.value === "cancel") return;
    e.preventDefault();
    const raw = document.getElementById("input-api").value.trim().replace(/\/+$/, "");
    if (!raw) return;
    saveSetting(COOKIE.api, raw);
    dlgApi.close();
    fetchState();
  });

  document.getElementById("form-token").addEventListener("submit", (e) => {
    const submitter = e.submitter;
    if (submitter?.value === "cancel") return;
    e.preventDefault();
    saveSetting(COOKIE.token, document.getElementById("input-token").value.trim());
    dlgToken.close();
    fetchState();
  });

  document.getElementById("form-refresh").addEventListener("submit", (e) => {
    const submitter = e.submitter;
    if (submitter?.value === "cancel") return;
    e.preventDefault();
    let n = Number(document.getElementById("input-refresh").value);
    if (!Number.isFinite(n) || n < 5) n = 5;
    if (n > 3600) n = 3600;
    saveSetting(COOKIE.refresh, Math.floor(n));
    dlgRefresh.close();
    scheduleNext();
  });
}

/* ---------------- boot ---------------- */

wireDialogs();
fetchState();
