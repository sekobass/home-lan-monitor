import io
import json
import socket
import struct
import tempfile
import threading
import time
import unittest
from contextlib import nullcontext
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import ANY, Mock, patch

from lan_monitor.investigation import Investigator, combined_information
from lan_monitor.lan_probe import (
    HTTP_LIMIT, SSDP_GROUP, SSDP_WFA, Endpoint, Evidence, HTTPResponseError, ProbeError, get_http, nbns_name, nbns_query,
    parse_description, parse_http, parse_spotify, query_netbios, ssdp_description, ssdp_search,
)
from lan_monitor.mdns import Profile, parse_browse
from lan_monitor.monitor import Monitor
from lan_monitor.config import NotificationConfig
from lan_monitor.oui import download_registry, lookup
from lan_monitor.scanner import Observation, ScanTimeout, UNKNOWN, verify_owner
from lan_monitor.store import Store

from .test_monitor import A, B, HOST, config_at, observed

SOURCE = str(HOST)
TARGET = "192.168.3.170"
PORT = 52869
SYNTHETIC_SECRETS = ("sample-secret-value", "fakeAccountId", "sample@example.test", "synthetic-alias-id")


def ssdp_packet(location, search_type="upnp:rootdevice"):
    return f"HTTP/1.1 200 OK\r\nLOCATION: {location}\r\nST: {search_type}\r\n\r\n".encode()


def description(model="WSR-1166DHPL2"):
    return f"""<root xmlns="urn:schemas-upnp-org:device-1-0"><device>
      <friendlyName>廊下のルーター</friendlyName><manufacturer>BUFFALO INC.</manufacturer>
      <modelName>AirStation {model}</modelName><modelNumber>{model}</modelNumber>
      <modelDescription>Wireless LAN Router</modelDescription>
      <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
      <serialNumber>sample-secret-value</serialNumber><UDN>fakeAccountId</UDN>
    </device></root>""".encode()


def spotify_response():
    return json.dumps({
        "status": 101, "brandDisplayName": "Amazon", "modelDisplayName": "Echo_Dot",
        "deviceType": "SPEAKER", "remoteName": "居間の機器",
        "aliases": [
            {"name": "部屋グループ", "id": "fakeAccountId", "isGroup": True},
            {"name": "リビング", "id": "synthetic-alias-id", "isGroup": "0"},
            {"name": "sample@example.test", "isGroup": False},
            {"name": "token: sample-secret-value", "isGroup": False},
        ],
        "publicKey": "sample-secret-value", "accessToken": "sample-secret-value", "userId": "fakeAccountId",
    }).encode()


class ProtocolTests(unittest.TestCase):
    def test_netbios_node_status_identifies_buffalo_and_omits_factory_suffix(self):
        transaction = 12345
        response = struct.pack("!6H", transaction, 0x8400, 0, 1, 0, 0)
        record = b"\x02" + struct.pack("!15sBH", b"GROUP          ", 0, 0x8000)
        record += struct.pack("!15sBH", b"LT-V200-012ABC ", 0, 0x0400)
        response += nbns_query(transaction)[12:-4] + struct.pack("!HHIH", 0x21, 1, 0, len(record)) + record
        self.assertEqual(nbns_name(response, transaction), "LT-V200-012ABC")
        self.assertEqual(nbns_name(response, transaction - 1), "")
        self.assertEqual(nbns_name(response[:-1], transaction), "")
        with patch("lan_monitor.lan_probe.socket.socket") as factory, patch(
            "lan_monitor.lan_probe.secrets.randbits", return_value=transaction,
        ):
            udp = factory.return_value.__enter__.return_value
            udp.recv.return_value = response
            result = query_netbios("eth0", SOURCE, TARGET, time.monotonic() + 1)
        udp.connect.assert_called_once_with((TARGET, 137))
        udp.send.assert_called_once_with(nbns_query(transaction))
        self.assertEqual((result.name, result.model, result.confidence), ("BUFFALO LT-V200", "LT-V200", "中"))
        self.assertNotIn("012ABC", repr(result))

    def test_ssdp_uses_roster_and_limited_multicast(self):
        packet = ssdp_packet(f"http://192.168.11.100:{PORT}/root.xml")
        self.assertEqual(ssdp_description(packet), (Endpoint(PORT, "/root.xml"), 1))
        with patch("lan_monitor.lan_probe.socket.socket") as factory:
            udp = factory.return_value.__enter__.return_value
            udp.recvfrom.side_effect = [(packet, ("192.168.3.99", 1900)), (packet, (TARGET, 1900)), TimeoutError]
            self.assertEqual(ssdp_search("eth0", SOURCE, {TARGET}, time.monotonic() + 1),
                             {TARGET: (Endpoint(PORT, "/root.xml"),)})
        udp.bind.assert_called_once_with((SOURCE, 0))
        udp.setsockopt.assert_any_call(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        for request, search_type in zip(udp.sendto.call_args_list, (SSDP_WFA, "upnp:rootdevice", "ssdp:all"), strict=True):
            self.assertTrue(request.args[0].startswith(b"M-SEARCH "))
            self.assertIn(f"ST: {search_type}\r\n".encode(), request.args[0])
            self.assertEqual(request.args[1], SSDP_GROUP)
        for value in ("http://8.8.8.8/root.xml", "http://router.example/root.xml", "https://192.168.3.2/",
                      "http://name:secret@192.168.3.2/", "http://192.168.3.2/%2e%2e/root.xml",
                      "http://192.168.3.2//outside", "http://192.168.3.2/root.xml?extra=1",
                      "http://127.0.0.1/root.xml", "http://192.168.3.2:0/root.xml"):
            with self.subTest(value=value):
                self.assertIsNone(ssdp_description(ssdp_packet(value)))

    def test_ssdp_prioritizes_wfa_and_deduplicates_description_endpoints(self):
        root = ssdp_packet(f"http://192.168.11.100:{PORT}/root.xml")
        all_service = ssdp_packet(f"http://{TARGET}:{PORT}/other.xml", "ssdp:all")
        wfa = ssdp_packet(f"http://192.168.11.100:{PORT}/simplecfg.xml", SSDP_WFA)
        duplicate = ssdp_packet(f"http://{TARGET}:{PORT}/simplecfg.xml", "ssdp:all")
        extra = ssdp_packet(f"http://{TARGET}:{PORT}/extra.xml", "ssdp:all")
        with patch("lan_monitor.lan_probe.socket.socket") as factory:
            udp = factory.return_value.__enter__.return_value
            packets = (all_service, root, wfa, duplicate, extra)
            udp.recvfrom.side_effect = [*((packet, (TARGET, 1900)) for packet in packets), TimeoutError]
            result = ssdp_search("eth0", SOURCE, {TARGET}, time.monotonic() + 1)
        self.assertEqual(result[TARGET], (Endpoint(PORT, "/simplecfg.xml"), Endpoint(PORT, "/root.xml"),
                                          Endpoint(PORT, "/other.xml")))

    def test_ssdp_unicast_queries_only_one_arp_target_and_rejects_other_senders(self):
        other = "192.168.3.99"
        wfa = ssdp_packet(f"http://192.168.11.100:{PORT}/simplecfg.xml", SSDP_WFA)
        with patch("lan_monitor.lan_probe.socket.socket") as factory:
            udp = factory.return_value.__enter__.return_value
            udp.recvfrom.side_effect = [(wfa, (other, 1900)), (wfa, (TARGET, 1900)), TimeoutError]
            self.assertEqual(ssdp_search("eth0", SOURCE, {TARGET, other}, time.monotonic() + 1, target=TARGET),
                             {TARGET: (Endpoint(PORT, "/simplecfg.xml"),)})
            sends = udp.sendto.call_args_list
            self.assertEqual(len(sends), 3)
            for request in sends:
                self.assertIn(f"HOST: {TARGET}:1900\r\n".encode(), request.args[0])
                self.assertEqual(request.args[1], (TARGET, 1900))
            factory.reset_mock()
            for address, roster in ((other, {TARGET}), ("8.8.8.8", {"8.8.8.8"})):
                with self.assertRaises(ProbeError):
                    ssdp_search("eth0", SOURCE, roster, time.monotonic() + 1, target=address)
            factory.assert_not_called()

    def test_upnp_models_and_xml_rejection(self):
        for model in ("WSR-1166DHPL", "WSR-1166DHPL2"):
            with self.subTest(model=model):
                result = parse_description(description(model), PORT)
                self.assertEqual((result.maker, result.model, result.kind, result.confidence), ("BUFFALO", model, "ルーター", "高"))
                self.assertEqual(result.reported_name, "廊下のルーター")
                self.assertEqual(len(result.details), 6)
                self.assertIn(":device:InternetGatewayDevice:1", result.details["deviceType"])
                self.assertNotIn(SYNTHETIC_SECRETS[0], repr(result))
        unsafe_xml = '<!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/passwd">]><root><device>&x;</device></root>'
        for data in (b"", b"<root><device>", b"<html/>", unsafe_xml.encode(), unsafe_xml.encode("utf-16-le"),
                     b"x" * (HTTP_LIMIT + 1)):
            with self.subTest(size=len(data)), self.assertRaises(ProbeError):
                parse_description(data, PORT)

    def test_spotify_only_retains_expected_fields_and_individual_names(self):
        result = parse_spotify(spotify_response(), 4070)
        self.assertEqual((result.maker, result.model, result.reported_name, result.confidence),
                         ("Amazon", "Echo Dot", "リビング", "高"))
        self.assertEqual(set(result.details), {"brandDisplayName", "modelDisplayName", "deviceType", "remoteName", "aliases"})
        for value in (*SYNTHETIC_SECRETS, "部屋グループ"):
            self.assertNotIn(value, repr(result))
        for data in (b"", b" ", b"""{"status":""", b"[]", b"{}", b'{"status":203,"modelDisplayName":"Echo_Dot"}',
                     b'{"aliases":[{"name":"group","isGroup":true}],"modelDisplayName":42}'):
            with self.subTest(data=data), self.assertRaises(ProbeError):
                parse_spotify(data, 4070)

    def request(self, response, endpoint, spotify=False):
        reader, writer = socket.socketpair()
        with reader, writer, patch("lan_monitor.lan_probe.open_tcp", return_value=reader) as connect:
            writer.sendall(response)
            writer.shutdown(socket.SHUT_WR)
            try:
                return get_http("eth0", SOURCE, TARGET, endpoint, time.monotonic() + 1, spotify=spotify), writer.recv(2048)
            finally:
                connect.assert_called_once_with("eth0", SOURCE, TARGET, endpoint.port, ANY)

    def test_http_only_reads_pinned_endpoint_and_selected_metadata(self):
        body = b'<title>BUFFALO AirStation</title><meta name="model-number" content="WSR-1166DHPL2">'
        header = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nServer: nginx/1.22.1\r\n"
        actual, request = self.request((header + "Set-Cookie: private=sample-secret-value\r\n\r\n").encode() + body,
                                       Endpoint(PORT, "/local"), spotify=True)
        self.assertIn(b"GET /local?action=getInfo HTTP/1.1", request)
        self.assertIn(f"Host: {TARGET}:{PORT}".encode(), request)
        result = parse_http(*actual, PORT)
        self.assertEqual((result.model, result.details["Server"]), ("WSR-1166DHPL2", "nginx/1.22.1"))
        self.assertNotIn(SYNTHETIC_SECRETS[0], repr(result))
        with self.assertRaises(ProbeError):
            parse_http(b"", "", 80)

    def test_fixed_spotify_paths_send_only_get_info(self):
        for path in ("/spotifyConnect", "/spotifyzc"):
            with self.subTest(path=path):
                _, request = self.request(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                                          Endpoint(4070, path), spotify=True)
                self.assertTrue(request.startswith(f"GET {path}?action=getInfo HTTP/1.1\r\n".encode()))

    def test_http_redirect_errors_size_truncation_and_timeout(self):
        for response in (
            b"HTTP/1.1 302 Found\r\nLocation: http://203.0.113.8/redirect\r\n\r\n",
            b"HTTP/1.1 503 Error\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nabc",
            b"", b"some invalid HTTP",
        ):
            with self.subTest(response=response), self.assertRaises(ProbeError):
                self.request(response, Endpoint(80, "/"))
        with patch("lan_monitor.lan_probe.open_tcp") as connect, self.assertRaises(ProbeError):
            get_http("eth0", SOURCE, "203.0.113.8", Endpoint(80, "/"), time.monotonic() + 1)
        connect.assert_not_called()
        reader, writer = socket.socketpair()
        with reader, writer, patch("lan_monitor.lan_probe.open_tcp", return_value=reader):
            with self.assertRaises(TimeoutError):
                get_http("eth0", SOURCE, TARGET, Endpoint(80, "/"), time.monotonic() + 0.02)

    def test_http_diagnostic_has_status_without_recording_the_header_values(self):
        response = b"HTTP/1.1 302\r\nLocation: https://sample.example.test/probe-token\r\n\r\n"
        with self.assertRaises(HTTPResponseError) as error:
            self.request(response, Endpoint(80, "/"))
        self.assertIn("HTTP 302", str(error.exception))
        self.assertNotIn("probe-token", str(error.exception))

    def test_spotify_mdns_only_exposes_a_valid_advertised_endpoint_in_memory(self):
        line = '=;eth0;IPv4;Device;_spotify-connect._tcp;local;device.local;192.168.3.170;12345;"CPath=/spotifyzc" "token=sample-secret-value"'
        records = list(parse_browse(line))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].spotify_endpoint, (TARGET, 12345, "/spotifyzc"))
        self.assertNotIn("sample-secret-value", repr(records))
        for txt in ('"CPath=//external"', '"CPath=/one" "CPath=/two"', '"CPath=/go?token=secret"'):
            self.assertIsNone(next(parse_browse(line[:line.index('"CPath')] + txt)).spotify_endpoint)

    def test_targeted_arp_checks_unique_mac_without_touching_other_hosts(self):
        raw = f"{TARGET}\t{A}\tExample\nEnding arp-scan 1.10.0: 1 hosts scanned. 1 responded"
        with patch("lan_monitor.scanner._run", return_value=raw) as run:
            self.assertTrue(verify_owner(config_at(Path("/unused")), "eth0", TARGET, A))
            self.assertFalse(verify_owner(config_at(Path("/unused")), "eth0", TARGET, B))
        self.assertEqual(run.call_args.args[0],
                         ["/usr/sbin/arp-scan", "--interface", "eth0", "--retry=2", "--timeout=300", TARGET])
        self.assertEqual(run.call_args.args[1], 5)


class InvestigatorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.config = replace(config_at(Path(temp.name)), mdns_enabled=False)
        self.store = Store(self.config.database)
        self.store.initialize()
        self.now = 100000
        self.store.begin_monitor(self.now, False)
        self.worker = Investigator(self.config, self.store, lambda: self.now)
        for method, options in (
            ("verify_owner", {"return_value": True}), ("query_netbios", {"side_effect": TimeoutError}),
            ("ssdp_search", {"return_value": {}}), ("get_http", {"side_effect": ConnectionRefusedError}),
            ("open_tcp", {"side_effect": ConnectionRefusedError}),
        ):
            mock = patch(f"lan_monitor.investigation.{method}", **options)
            setattr(self, method, mock.start())
            self.addCleanup(mock.stop)

    def scan(self, observations, profiles=None):
        owners, _, new_macs, reconnected = self.store.complete_scan(observations, self.now, False)
        self.worker.publish(owners, profiles or {}, new_macs, {mac: ("eth0", SOURCE) for mac in observations},
                            reconnected=reconnected)
        return owners

    def start(self, mac=A, manual=True):
        self.assertEqual(self.store.enqueue_investigations([mac], self.now, manual), 1)
        return self.store.claim_investigation(self.now)

    def test_stale_location_targets_only_actual_responder_and_saves_safe_evidence(self):
        self.scan(observed(A))
        endpoint, _ = ssdp_description(ssdp_packet(f"http://192.168.11.100:{PORT}/root.xml"))
        self.ssdp_search.return_value = {TARGET: (endpoint,)}
        self.get_http.side_effect = None
        self.get_http.return_value = (description(), "")
        self.worker.execute(self.start(), self.worker.snapshot)
        self.get_http.assert_called_once()
        self.assertEqual(self.get_http.call_args.args[:4], ("eth0", SOURCE, TARGET, Endpoint(PORT, "/root.xml")))
        states, evidence = self.store.investigation_data()
        self.assertEqual((states[A]["state"], evidence[A][0]["model"]), ("complete", "WSR-1166DHPL2"))
        self.assertEqual(self.verify_owner.call_count, 2)

    def test_manual_ssdp_uses_unicast_on_multicast_miss_and_identifies_both_wfa_models(self):
        for index, model in enumerate(("WSR-1166DHPL2", "WSR-1166DHPL")):
            with self.subTest(model=model):
                if index:
                    self.now += 61
                    self.worker.ssdp_cache.clear()
                    self.ssdp_search.reset_mock()
                    self.get_http.reset_mock()
                mac, ip = (A, TARGET) if index == 0 else (B, "192.168.3.187")
                self.scan(observed(mac))
                self.ssdp_search.side_effect = [{}, {ip: (Endpoint(PORT, "/simplecfg.xml"), Endpoint(PORT, "/root.xml"))}]
                xml = description(model).replace(b"urn:schemas-upnp-org:device:InternetGatewayDevice:1", SSDP_WFA.encode())
                self.get_http.side_effect = [(xml, "")]
                self.worker.execute(self.start(mac), self.worker.snapshot)
                self.assertEqual([call.kwargs for call in self.ssdp_search.call_args_list], [{}, {"target": ip}])
                self.get_http.assert_called_once_with("eth0", SOURCE, ip, Endpoint(PORT, "/simplecfg.xml"), ANY)
                states, evidence = self.store.investigation_data()
                self.assertEqual((states[mac]["state"], evidence[mac][0]["model"]), ("complete", model))
                self.assertEqual(evidence[mac][0]["details"]["deviceType"], SSDP_WFA)

    def test_ssdp_tries_next_description_if_first_has_no_model(self):
        self.scan(observed(A))
        options = (Endpoint(PORT, "/simplecfg.xml"), Endpoint(PORT, "/root.xml"), Endpoint(PORT, "/other.xml"))
        self.ssdp_search.return_value = {TARGET: options}
        self.get_http.side_effect = [(b"<root><device><modelName>WFADevice</modelName></device></root>", ""),
                                     (description(), "")]
        self.worker.execute(self.start(), self.worker.snapshot)
        self.ssdp_search.assert_called_once()
        self.assertEqual([call.args[3] for call in self.get_http.call_args_list], list(options[:2]))
        self.assertEqual(self.store.investigation_data()[1][A][0]["model"], "WSR-1166DHPL2")

    def test_no_registration_after_ip_owner_changes_during_investigation(self):
        self.scan(observed(A))

        def reassign(*_):
            self.now += 1
            self.scan({B: Observation({TARGET}, "Example")})
            return Evidence("netbios", 137, "BUFFALO LT-V200", model="LT-V200", confidence="中")

        self.query_netbios.side_effect = reassign
        self.worker.execute(self.start(), self.worker.snapshot)
        states, evidence = self.store.investigation_data()
        self.assertEqual(states[A]["state"], "failed")
        self.assertEqual(evidence, {})
        self.get_http.assert_not_called()
        self.ssdp_search.assert_not_called()

    def test_final_arp_mismatch_discards_result_between_periodic_scans(self):
        self.scan(observed(A))
        self.verify_owner.side_effect = [True, False]
        self.query_netbios.side_effect = None
        self.query_netbios.return_value = Evidence("netbios", 137, "BUFFALO LT-V200", model="LT-V200", confidence="中")
        self.worker.execute(self.start(), self.worker.snapshot)
        states, evidence = self.store.investigation_data()
        self.assertEqual(states[A]["state"], "failed")
        self.assertIn("再確認", states[A]["message"])
        self.assertNotIn(A, evidence)
        self.assertEqual(self.verify_owner.call_count, 2)

    def test_arp_retries_transient_timeout_and_no_reply_once_each(self):
        self.scan(observed(A))
        self.verify_owner.side_effect = [ScanTimeout("模擬"), True, None, True]
        self.query_netbios.side_effect = None
        self.query_netbios.return_value = Evidence("netbios", 137, name="LT-V200", model="LT-V200")
        self.worker.execute(self.start(), self.worker.snapshot)
        states, evidence = self.store.investigation_data()
        self.assertEqual(states[A]["outcome"], "identified")
        self.assertEqual([item["status"] for item in states[A]["protocols"]["arp_before"]], ["timeout", "success"])
        self.assertEqual([item["status"] for item in states[A]["protocols"]["arp_after"]], ["no_response", "success"])
        self.assertEqual(evidence[A][0]["model"], "LT-V200")
        self.assertEqual([call.kwargs["timeout"] for call in self.verify_owner.call_args_list], [5] * 4)

    def test_cancel_during_verification_suppresses_retry_and_followup(self):
        self.scan(observed(A))
        job = self.start()

        def cancel(*args, **kwargs):
            self.store.cancel_investigations(self.now, A)
            raise ScanTimeout("模擬")

        self.verify_owner.side_effect = cancel
        self.worker.execute(job, self.worker.snapshot)
        self.verify_owner.assert_called_once()
        self.query_netbios.assert_not_called()
        self.assertEqual(self.store.investigation_data()[0][A]["state"], "canceled")

    def test_cancel_running_and_deduplicate_queue_without_more_requests(self):
        self.scan(observed(A, B))
        self.assertEqual(self.store.enqueue_investigations([A, A, B], self.now, True), 2)
        self.assertEqual(self.store.enqueue_investigations([A, B], self.now, True), 0)
        job = self.store.claim_investigation(self.now)

        def cancel(*_):
            self.assertEqual(self.store.cancel_investigations(self.now), 2)
            return Evidence("netbios", 137, reported_name="sample")

        self.query_netbios.side_effect = cancel
        self.worker.execute(job, self.worker.snapshot)
        states, evidence = self.store.investigation_data()
        self.assertEqual({item["state"] for item in states.values()}, {"canceled"})
        self.assertEqual(evidence, {})
        self.get_http.assert_not_called()
        self.assertIsNone(self.store.claim_investigation(self.now))

    def test_manual_amazon_4070_without_spotify_keeps_service_unknown_on_empty_json(self):
        self.scan({A: Observation({TARGET}, "Amazon Technologies Inc."), **observed(B)})
        self.get_http.side_effect = [(b"", ""), ConnectionRefusedError, ConnectionRefusedError]
        opened = nullcontext()
        self.open_tcp.side_effect = [opened, ConnectionRefusedError, opened, ConnectionRefusedError, ConnectionRefusedError]
        self.worker.execute(self.start(), self.worker.snapshot)
        self.assertEqual(self.open_tcp.call_args_list[0].args[:4], ("eth0", SOURCE, TARGET, 4070))
        spotify_calls = [call for call in self.get_http.call_args_list if call.kwargs.get("spotify")]
        self.assertEqual([call.args[3].path for call in spotify_calls], ["/spotifyConnect", "/spotifyzc"])
        states, evidence = self.store.investigation_data()
        self.assertEqual(states[A]["state"], "failed")
        self.assertIn("Spotify getInfo", states[A]["message"])
        self.assertEqual(states[A]["outcome"], "partial")
        self.assertEqual([row["status"] for row in states[A]["protocols"]["spotify"]], ["invalid", "refused"])
        self.assertEqual(evidence[A][0]["source"], "tcp")
        self.assertIn("サービス", evidence[A][0]["details"])
        self.assertEqual(evidence[A][0]["details"]["TCP 接続を確認"], "443/TCP、4070/TCP")
        self.assertEqual(combined_information(None, None, evidence[A], "Amazon")[0]["name"], UNKNOWN)
        # The other queued device still runs after the empty response.
        self.get_http.side_effect = ConnectionRefusedError
        self.open_tcp.side_effect = ConnectionRefusedError
        self.worker.execute(self.start(B), self.worker.snapshot)
        self.assertEqual(self.store.investigation_data()[0][B]["state"], "failed")

    def test_spotify_fallback_stops_on_first_supported_path_even_with_no_cpath_advertisement(self):
        profile = Profile({}, (), ("_spotify-connect._tcp",), UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN, "低", ())
        self.scan({A: Observation({TARGET}, "Amazon Technologies Inc.")}, {A: profile})
        self.open_tcp.side_effect = [nullcontext(), *([ConnectionRefusedError] * 4)]
        self.get_http.side_effect = [(spotify_response(), "")]
        self.worker.execute(self.start(), self.worker.snapshot)
        self.get_http.assert_called_once_with("eth0", SOURCE, TARGET, Endpoint(4070, "/spotifyConnect"), ANY, spotify=True)
        self.assertEqual(self.store.investigation_data()[1][A][0]["model"], "Echo Dot")

    def test_spotify_fallback_uses_old_path_when_first_response_is_empty(self):
        self.scan({A: Observation({TARGET}, "Amazon Technologies Inc.")})
        self.open_tcp.side_effect = [nullcontext(), *([ConnectionRefusedError] * 4)]
        self.get_http.side_effect = [(b"", ""), (spotify_response(), "")]
        self.worker.execute(self.start(), self.worker.snapshot)
        self.assertEqual([call.args[3].path for call in self.get_http.call_args_list], ["/spotifyConnect", "/spotifyzc"])
        states, evidence = self.store.investigation_data()
        self.assertNotIn("Spotify getInfo", states[A]["message"])
        self.assertEqual(evidence[A][0]["model"], "Echo Dot")

    def test_manual_amazon_with_closed_4070_does_not_request_fixed_paths(self):
        self.scan({A: Observation({TARGET}, "Amazon Technologies Inc.")})
        self.worker.execute(self.start(), self.worker.snapshot)
        self.get_http.assert_called_once_with("eth0", SOURCE, TARGET, Endpoint(80, "/"), ANY)

    def test_automatic_investigation_never_uses_manual_amazon_fallback(self):
        self.scan({A: Observation({TARGET}, "Amazon Technologies Inc.")})
        with patch("lan_monitor.investigation.open_tcp") as opened:
            self.worker.execute(self.start(manual=False), self.worker.snapshot)
        opened.assert_not_called()
        self.ssdp_search.assert_called_once()
        self.assertEqual(self.get_http.call_args.args[3], Endpoint(80, "/"))

    def test_spotify_worker_uses_advertised_path_and_does_not_persist_it(self):
        profile = Profile({}, (), ("_spotify-connect._tcp",), UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN, "低", (),
                          spotify_endpoints=((TARGET, 51234, "/chosen-path"),))
        self.scan({A: Observation({TARGET}, "Amazon Technologies Inc.")}, {A: profile})
        self.store.save_mdns_profiles({A: profile}, self.now)
        self.get_http.side_effect = None
        self.get_http.return_value = (spotify_response(), "")
        self.worker.execute(self.start(), self.worker.snapshot)
        self.get_http.assert_called_once()
        self.assertEqual(self.get_http.call_args.args[:4], ("eth0", SOURCE, TARGET, Endpoint(51234, "/chosen-path")))
        self.assertTrue(self.get_http.call_args.kwargs["spotify"])
        self.assertNotIn(4070, [call.args[3] for call in self.open_tcp.call_args_list])
        _, evidence = self.store.investigation_data()
        self.assertEqual(evidence[A][0]["reported_name"], "リビング")
        self.assertNotIn("/chosen-path", repr(evidence))
        self.assertNotIn("spotify_endpoints", self.store.mdns_profile(A))

    def test_arp_failure_distinct_from_three_misses_and_cached_protocol_replies(self):
        self.scan(observed(A))
        self.store.save_mdns_profiles({A: Profile({}, (), ("_spotify-connect._tcp",), UNKNOWN, UNKNOWN,
                                                 UNKNOWN, UNKNOWN, "低", ())}, self.now)
        for count in range(1, 4):
            self.now += 300
            self.scan({})
            self.now += 1
            self.store.fail_scan(self.now, "synthetic failure")
            row = self.store.device(A)
            self.assertEqual((row["misses"], row["online"]), (count, int(count < 3)))
        self.assertEqual(self.store.status()["scan_error"], "synthetic failure")

    def test_saved_evidence_preserved_on_failure_and_conflict_and_fields_unchanged(self):
        self.scan(observed(A))
        self.store.save_device(A, "手動登録名", "設置場所", "用途", "備考")
        self.store.approval(A, True, self.now)
        original = dict(self.store.device(A))
        original_events = [tuple(row) for row in self.store.events()]
        job = self.start()
        self.store.finish_investigation(job, TARGET, self.now, [parse_spotify(spotify_response(), 4070)], "ok")
        saved = self.store.investigation_data()[1][A][0]
        self.now += 61
        self.worker.execute(self.start(), self.worker.snapshot)
        states, evidence = self.store.investigation_data()
        self.assertEqual(states[A]["state"], "failed")
        self.assertEqual(evidence[A][0], saved)
        self.now += 61
        self.store.finish_investigation(self.start(), TARGET, self.now, [
            Evidence("spotify", 4070, "Echo Show", "Amazon", "Echo Show 8", confidence="高"),
            parse_description(description(), PORT),
        ], "ok")
        _, evidence = self.store.investigation_data()
        old = next(item for item in evidence[A] if item["source"] == "spotify")
        self.assertEqual(old["model"], "Echo Dot")
        self.assertEqual(old["observed_at"], saved["observed_at"])
        self.assertIn("矛盾", old["details"]["照合結果"])
        identity, reported, conflicts, _ = combined_information(None, None, evidence[A], "")
        self.assertEqual((identity["maker"], identity["model"]), (UNKNOWN, UNKNOWN))
        self.assertIn("maker", conflicts)
        self.assertEqual(reported["name"], "リビング")
        self.assertEqual(dict(self.store.device(A)), original)
        self.assertEqual([tuple(row) for row in self.store.events()], original_events)
        with self.store.connection() as db:
            raw = " ".join(row[0] for row in db.execute("SELECT data FROM device_evidence"))
        for value in SYNTHETIC_SECRETS:
            self.assertNotIn(value, raw)

    def test_high_confidence_mdns_and_multi_signal_echo_candidates(self):
        weak = {**asdict(Evidence("http", 80, "wrong name", "Other", "wrong model", confidence="中")), "observed_at": self.now}
        mdns = {"name": "iPad", "model": "iPad13,1", "maker": "Apple", "confidence": "高"}
        result, _, _, _ = combined_information(mdns, None, [weak], "Amazon Technologies Inc.")
        self.assertEqual((result["name"], result["model"], result["maker"]), ("iPad", "iPad13,1", "Apple"))
        fire = {"name": "Fire TV Stick", "maker": "Amazon", "confidence": "高"}
        echo = {**asdict(Evidence("http", 80, "Echo", "Amazon", "Echo Dot", confidence="中")), "observed_at": self.now}
        result, _, _, _ = combined_information(fire, None, [echo], "Amazon")
        self.assertEqual((result["name"], result["model"]), ("Fire TV Stick", UNKNOWN))
        result, _, _, candidate = combined_information(
            {"services": ["_occam._udp", "_matter._tcp"]}, None, [], "Amazon Technologies Inc.",
        )
        self.assertEqual(result["model"], UNKNOWN)
        self.assertEqual(set(candidate), {"_occam._udp", "_matter._tcp"})
        _, _, _, candidate = combined_information({"services": ["_matter._tcp", "_matterd._udp"]}, None, [], "Amazon")
        self.assertEqual(candidate, [])

    def test_batch_worker_wait_does_not_block_arp_or_ntfy(self):
        devices = observed(*(f"00:11:22:33:00:{host:02x}" for host in range(1, 61)))
        for observation in devices.values():
            observation.probe_path = ("eth0", SOURCE)
        self.scan(devices)
        self.assertEqual(self.store.enqueue_investigations(devices, self.now, True), 60)
        started, release = threading.Event(), threading.Event()

        def blocked(*_):
            started.set()
            release.wait(3)
            raise TimeoutError

        self.query_netbios.side_effect = blocked
        sent = Mock(return_value=(None, 0))
        monitor = Monitor(replace(self.config, interval=60), NotificationConfig(True), scanner=lambda _: devices,
                          sender=sent, clock=lambda: self.now)
        with self.worker:
            try:
                self.assertTrue(started.wait(2))
                self.now += 60
                monitor.investigator = self.worker
                self.store.begin_monitor(self.now, True)
                self.store.test_notification(self.now)
                self.assertTrue(monitor.tick())
                self.assertEqual(monitor.store.status()["last_scan"], self.now)
                sent.assert_called_once()
                self.assertEqual(self.query_netbios.call_count, 1)
                states = [item["state"] for item in self.store.investigation_data()[0].values()]
                self.assertEqual((states.count("running"), states.count("queued")), (1, 59))
            finally:
                release.set()

    def test_unicast_ssdp_timeout_does_not_block_periodic_monitoring(self):
        self.scan(observed(A))
        self.assertEqual(self.store.enqueue_investigations([A], self.now, True), 1)
        waiting, release = threading.Event(), threading.Event()

        def ssdp(*_, target=None):
            if target is None:
                return {}
            waiting.set()
            release.wait(3)
            raise TimeoutError

        self.ssdp_search.side_effect = ssdp
        monitor = Monitor(self.config, NotificationConfig(False), scanner=lambda _: observed(A),
                          clock=lambda: self.now)
        with self.worker:
            try:
                self.assertTrue(waiting.wait(2))
                self.now += 300
                self.assertTrue(monitor.tick())
                self.assertEqual(self.store.status()["last_scan"], self.now)
                self.assertEqual(self.store.device(A)["online"], 1)
            finally:
                release.set()
        status = self.store.investigation_data()[0][A]
        self.assertEqual(status["state"], "failed")
        self.assertIn("SSDP ユニキャスト タイムアウト", status["message"])
        self.assertEqual(status["outcome"], "no_response")

    def test_bind_permission_error_is_diagnosed_without_leaking_response_data(self):
        self.scan(observed(A))
        self.ssdp_search.side_effect = PermissionError(1, "test-secret-body")
        with self.assertLogs("lan_monitor.investigation", level="WARNING") as log:
            self.worker.execute(self.start(manual=False), self.worker.snapshot)
        job = self.store.investigation_data()[0][A]
        self.assertEqual(job["outcome"], "error")
        self.assertEqual(job["protocols"]["ssdp"][0]["status"], "error")
        self.assertIn("SO_BINDTODEVICE", job["protocols"]["ssdp"][0]["reason"])
        combined = repr(job) + repr(log.output)
        self.assertNotIn("test-secret-body", combined)
        self.assertIn("interface=eth0", repr(log.output))

    def test_excluded_before_enrichment_and_reschedule_automatic_failure(self):
        self.scan(observed(A))
        self.verify_owner.return_value = False
        self.worker.execute(self.start(manual=False), self.worker.snapshot)
        job = self.store.investigation_data()[0][A]
        self.assertEqual(job["outcome"], "excluded")
        self.assertEqual(job["protocols"]["arp_before"][0]["status"], "invalid")
        self.get_http.assert_not_called()
        self.assertEqual(self.store.enqueue_investigations([A], self.now + 299, False), 0)
        self.assertEqual(self.store.enqueue_investigations([A], self.now + 300, False), 1)

    def test_reconnecting_unknown_device_preempts_batch_with_a_short_cooldown(self):
        self.scan(observed(A, B))
        self.store.finish_investigation(self.start(manual=False), TARGET, self.now, [], "模擬")
        self.assertEqual(self.store.enqueue_investigations([B], self.now, manual=True), 1)
        self.now += 15
        self.scan(observed(B))
        self.now += 15
        self.scan(observed(A, B))
        self.worker.queue_automatic(self.worker.snapshot)
        self.assertEqual(self.store.investigation_data()[0][A]["state"], "failed")
        self.now += 15
        self.scan(observed(B))
        self.now += 16
        self.scan(observed(A, B))
        self.worker.queue_automatic(self.worker.snapshot)
        job = self.store.claim_investigation(self.now)
        self.assertEqual((job["mac"], job["priority"]), (A, 1))
        self.assertEqual(self.store.device(A)["online"], 1)
        self.assertFalse(self.store.events("online"))
        self.assertEqual(self.store.investigation_data()[0][B]["state"], "queued")

    def test_auto_limit_and_reserved_slots_keep_new_devices_ahead_of_full_manual_batch(self):
        batch = [f"00:11:22:33:00:{host:02x}" for host in range(1, 66)]
        fresh = [f"00:11:22:33:00:{host:02x}" for host in range(100, 106)]
        self.scan(observed(*batch))
        self.assertEqual(self.store.enqueue_investigations(batch, self.now, manual=True), 60)
        self.now += 60
        self.scan(observed(*batch, *fresh))
        self.worker.queue_automatic(self.worker.snapshot)
        states = self.store.investigation_data()[0]
        self.assertEqual(len(states), 64)
        self.assertEqual(sum(states.get(mac, {}).get("priority") == 1 for mac in fresh), 4)
        self.assertEqual(self.store.claim_investigation(self.now)["mac"], fresh[0])
        self.assertEqual(sum(item["state"] == "running" for item in self.store.investigation_data()[0].values()), 1)

    def test_auto_queue_skips_known_product_even_without_model(self):
        self.scan(observed(A, B))
        profile = Profile({}, (), (), "iPad", "Apple", UNKNOWN, "タブレット", "中", ())
        self.store.save_mdns_profiles({A: profile}, self.now)
        self.worker.queue_automatic(self.worker.snapshot)
        self.assertEqual(set(self.store.investigation_data()[0]), {B})

    def test_existing_queue_survives_priority_column_upgrade(self):
        self.scan(observed(A))
        self.assertEqual(self.store.enqueue_investigations([A], self.now, manual=True), 1)
        with self.store.connection(write=True) as database:
            database.execute("ALTER TABLE device_investigations DROP COLUMN priority")
        self.store.initialize()
        job = self.store.claim_investigation(self.now)
        self.assertEqual((job["mac"], job["manual"], job["priority"]), (A, 1, 0))

    def test_fresh_mdns_identification_counts_when_active_probes_do_not_answer(self):
        profile = Profile({}, (), ("_companion-link._tcp",), "iPad", "Apple", "iPad13,1", "タブレット", "高", ())
        self.scan(observed(A), {A: profile})
        self.store.save_mdns_profiles({A: profile}, self.now)
        self.worker.execute(self.start(), self.worker.snapshot)
        job = self.store.investigation_data()[0][A]
        self.assertEqual(job["outcome"], "identified")
        self.assertEqual(job["protocols"]["mdns"][0]["info"]["型式"], "iPad13,1")
        self.assertEqual(job["protocols"]["netbios"][0]["status"], "timeout")

    def test_migration_existing_sqlite_keeps_device_settings_approval_and_events(self):
        self.scan(observed(A))
        self.store.save_device(A, "name", "location", "purpose", "notes")
        self.store.approval(A, True, self.now)
        with self.store.connection(write=True) as db:
            db.execute("DROP TABLE device_evidence")
            db.execute("DROP TABLE device_investigations")
        previous = dict(self.store.device(A)), [tuple(row) for row in self.store.events()]
        for _ in range(2):
            self.store.initialize()
        self.assertEqual((dict(self.store.device(A)), [tuple(row) for row in self.store.events()]), previous)
        self.assertEqual(self.store.investigation_data(), ({}, {}))


class RegistryTests(unittest.TestCase):
    def test_ieee_update_is_atomic_and_uses_longest_nonlocal_prefix(self):
        csv_header = b"Registry,Assignment,Organization Name,Organization Address\n"
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "monitor.sqlite3"
            registry = database.with_name("oui.json")
            opener = Mock()
            opener.open.side_effect = [io.BytesIO(csv_header + entry) for entry in (
                b"MA-L,001122,Broad Vendor,Example\n", b"MA-M,0011223,Medium Vendor,Example\n",
                b"MA-S,001122334,Narrow Vendor,Example\nMA-S,021122334,Private Vendor,Example\n",
            )]
            self.assertEqual(download_registry(registry, opener), 4)
            self.assertEqual(lookup(database, A), "Narrow Vendor")
            self.assertEqual(lookup(database, "00:11:22:30:99:00"), "Medium Vendor")
            self.assertEqual(lookup(database, "00:11:22:90:99:00"), "Broad Vendor")
            self.assertEqual(lookup(database, "02:11:22:33:44:aa"), "")
            self.assertTrue(all(call.args[0].startswith("https://standards-oui.ieee.org/") for call in opener.open.call_args_list))
            old = registry.read_bytes()
            opener.open.side_effect = [io.BytesIO(csv_header + b"MA-L,001122,Changed,Example\n"), io.BytesIO(b"invalid csv")]
            with self.assertRaises(ValueError):
                download_registry(registry, opener)
            self.assertEqual(registry.read_bytes(), old)
