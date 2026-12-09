
"""CGR switch - an os-ken (OpenFlow 1.3) application.

Learning switch with a per-host connection limit and TCP statistics.
Diogo Filipe 77006
Run it with:      osken-manager controller/cgr_switch.py
Then, in another terminal:      cgr-net --topo tree,2
"""

import os
import sys
import time

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import (
    CONFIG_DISPATCHER,
    MAIN_DISPATCHER,
    set_ev_cls
)
from os_ken.lib.packet import ether_types
from os_ken.ofproto import ofproto_v1_3

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ofhelpers  # noqa: E402


CONFIG_FILE = os.environ.get(
    "CGR_CONFIG",
    os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..",
        "config",
        "limits.yaml"
    )
)

PRIO_L2 = 10
PRIO_IP = 20


class CGRSwitch(app_manager.OSKenApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.config = ofhelpers.load_config(CONFIG_FILE)

        self.idle_timeout = self.config["idle_timeout"]
        self.limits = self.config["limited_hosts"]
        self.tcp_stats_file = self.config["tcp_stats_file"]

        self.logger.info(
            "CGR switch loaded: idle_timeout=%ss, limited hosts %s, TCP stats in %s",
            self.idle_timeout,
            self.limits or "none",
            self.tcp_stats_file
        )

        # TODO 1: iinicializar as estruturas para gerir MACs, fluxos e os destinos.

        self.mac_to_port = {}

        # IPv4 microflows being accounted for.
        self.tracked = {}

        # Cookie -> flow information.
        self.by_cookie = {}

        self.next_cookie = 1

        # Destinations currently in use by each limited host.
        self.in_use = {}

    # ------------------------------------------------------------------
    # SWITCH CONNECTS
    # ------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):

        datapath = ev.msg.datapath

        self.logger.info(
            "switch %016x connected",
            datapath.id
        )

        ofhelpers.install_table_miss(datapath)

        # TODO 2: limpar a memoria do switch que se ligou.

        self.mac_to_port[datapath.id] = {}

        for info in [
            i for i in self.by_cookie.values()
            if i["dpid"] == datapath.id
        ]:
            self.untrack(info)

    # ------------------------------------------------------------------
    # HELPERS
    # ------------------------------------------------------------------

    @staticmethod
    def flow_key(h):
        """Identifies an IPv4 microflow."""

        sport = dport = 0

        if h.tcp:
            sport = h.tcp.src_port
            dport = h.tcp.dst_port

        elif h.udp:
            sport = h.udp.src_port
            dport = h.udp.dst_port

        return (
            h.ip.src,
            h.ip.dst,
            h.ip.proto,
            sport,
            dport
        )

    @staticmethod
    def ip_match(parser, in_port, h):
        """Exact match for an IPv4 microflow."""

        fields = dict(
            in_port=in_port,
            eth_src=h.eth.src,
            eth_dst=h.eth.dst,
            eth_type=ether_types.ETH_TYPE_IP,
            ipv4_src=h.ip.src,
            ipv4_dst=h.ip.dst,
            ip_proto=h.ip.proto
        )

        if h.tcp:
            fields.update(
                tcp_src=h.tcp.src_port,
                tcp_dst=h.tcp.dst_port
            )

        elif h.udp:
            fields.update(
                udp_src=h.udp.src_port,
                udp_dst=h.udp.dst_port
            )

        return parser.OFPMatch(**fields)

    # ------------------------------------------------------------------

    def limit_allows(self, h):
        """Check whether a host can communicate with a destination."""

        src = h.ip.src
        dst = h.ip.dst

        if src not in self.limits:
            return True

        used = self.in_use.get(src, {})

        return (
            dst in used
            or len(used) < self.limits[src]
        )

    # ------------------------------------------------------------------

    def track(self, key, dpid):
        """Start accounting for a microflow."""

        info = {
            "key": key,
            "dpid": dpid,
            "cookie": self.next_cookie,
            "start_time": None
        }

        self.next_cookie += 1

        self.tracked[key] = info
        self.by_cookie[info["cookie"]] = info

        src = key[0]
        dst = key[1]

        if src in self.limits:

            used = self.in_use.setdefault(src, {})

            if dst not in used:

                self.logger.info(
                    "LIMIT %s: destination %s in use (%d/%d)",
                    src,
                    dst,
                    len(used) + 1,
                    self.limits[src]
                )

            used[dst] = used.get(dst, 0) + 1

        return info

    # ------------------------------------------------------------------

    def untrack(self, info):
        """Stop accounting for a microflow."""

        self.by_cookie.pop(info["cookie"], None)

        if self.tracked.get(info["key"]) is info:
            del self.tracked[info["key"]]

        src = info["key"][0]
        dst = info["key"][1]

        used = self.in_use.get(src)

        if used and dst in used:

            used[dst] -= 1

            if used[dst] == 0:

                del used[dst]

                self.logger.info(
                    "LIMIT %s: destination %s freed (%d/%d)",
                    src,
                    dst,
                    len(used),
                    self.limits[src]
                )

    # ------------------------------------------------------------------
    # PACKET_IN
    # ------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):

        msg = ev.msg
        datapath = msg.datapath

        ofp = datapath.ofproto
        parser = datapath.ofproto_parser

        dpid = datapath.id
        in_port = msg.match["in_port"]

        h = ofhelpers.Headers(msg.data)

        # Ignore LLDP packets.

        if h.eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        # TODO 3: Aprender o endereço MAC de origem e a respetiva porta.

        table = self.mac_to_port.setdefault(dpid, {})
        table[h.eth.src] = in_port

        # TODO 4: descobrir a porta de saída através do MAC de destino.

        out_port = table.get(
            h.eth.dst,
            ofp.OFPP_FLOOD
        )

        self.logger.debug(
            "s%d: %s -> %s in=%s out=%s",
            dpid,
            h.eth.src,
            h.eth.dst,
            in_port,
            out_port
        )

        if out_port == in_port:
            return

        # --------------------------------------------------------------
        # NON-IPv4 TRAFFIC
        # --------------------------------------------------------------

        if h.ip is None:

            if out_port != ofp.OFPP_FLOOD:

                match = parser.OFPMatch(
                    in_port=in_port,
                    eth_src=h.eth.src,
                    eth_dst=h.eth.dst,
                    eth_type=h.eth.ethertype
                )

                ofhelpers.add_flow(
                    datapath,
                    PRIO_L2,
                    match,
                    [parser.OFPActionOutput(out_port)],
                    idle_timeout=self.idle_timeout
                )

            ofhelpers.send_packet_out(
                datapath,
                msg,
                in_port,
                out_port
            )

            return

        # --------------------------------------------------------------
        # IPv4 TRAFFIC
        # --------------------------------------------------------------

        # TODO 5: verificar se o host vonsegue comunicar com o destino.

        if not self.limit_allows(h):

            self.logger.info(
                "BLOCK %s -> %s (limit %d reached: %s)",
                h.ip.src,
                h.ip.dst,
                self.limits[h.ip.src],
                sorted(self.in_use[h.ip.src])
            )

            return

        # --------------------------------------------------------------
        # TODO 6: registar fluxo IPv4 para controlar as ligacoes ativas.   
        # --------------------------------------------------------------

        if out_port != ofp.OFPP_FLOOD:

            key = self.flow_key(h)

            info = self.tracked.get(key)

            match = self.ip_match(
                parser,
                in_port,
                h
            )

            actions = [
                parser.OFPActionOutput(out_port)
            ]

            if info is None or info["dpid"] == dpid:

                if info is None:
                    info = self.track(key, dpid)

                ofhelpers.add_flow(
                    datapath,
                    PRIO_IP,
                    match,
                    actions,
                    idle_timeout=self.idle_timeout,
                    notify_removal=True,
                    cookie=info["cookie"]
                )

            else:

                ofhelpers.add_flow(
                    datapath,
                    PRIO_IP,
                    match,
                    actions,
                    idle_timeout=self.idle_timeout
                )

            # ----------------------------------------------------------
            # TODO 7: Detetar o SYN e registar o início da ligação TCP.
            # ----------------------------------------------------------

            if h.is_tcp_syn() and info["start_time"] is None:

                info["start_time"] = time.time()

                self.logger.info(
                    "TCP START %s:%d -> %s:%d",
                    h.ip.src,
                    h.tcp.src_port,
                    h.ip.dst,
                    h.tcp.dst_port
                )

        # Forward packet.

        ofhelpers.send_packet_out(
            datapath,
            msg,
            in_port,
            out_port
        )

    # ------------------------------------------------------------------
    # FLOW_REMOVED
    # ------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def flow_removed_handler(self, ev):

        msg = ev.msg

        self.logger.info(
            "FLOW_REMOVED switch %016x cookie=%d reason=%d bytes=%d match=%s",
            msg.datapath.id,
            msg.cookie,
            msg.reason,
            msg.byte_count,
            msg.match
        )

        info = self.by_cookie.get(msg.cookie)

        if info is None:
            return

        # TODO 8:Libertar o destino quando o ultimo  terminar.

        self.untrack(info)

        # --------------------------------------------------------------
        # TODO 9: escrever csv
        # --------------------------------------------------------------

        key = info["key"]

        src_ip = key[0]
        dst_ip = key[1]
        protocol = key[2]
        src_port = key[3]
        dst_port = key[4]

        start_time = info.get("start_time")

        # Only record TCP flows for which we observed the initial SYN.

        if protocol == 6 and start_time is not None:

            duration = time.time() - start_time

            row = {
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "bytes": msg.byte_count,
                "packets": msg.packet_count,
                "duration_s": round(duration, 6)
            }

            ofhelpers.append_tcp_stats(
                self.tcp_stats_file,
                row
            )

            self.logger.info(
                "TCP END %s:%d -> %s:%d | bytes=%d packets=%d duration=%.3fs",
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                msg.byte_count,
                msg.packet_count,
                duration
            )
