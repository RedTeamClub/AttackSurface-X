import asyncio
import socket
import unittest

from attacksurface_x import parse_ports, render_markdown, scan_ports, ReconReport, PortFinding, HttpAudit


class TestAttackSurfaceX(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(parse_ports("443, 80, 8000-8002"), [80, 443, 8000, 8001, 8002])

    def test_scan_local_open_port(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            findings = asyncio.run(scan_ports("127.0.0.1", [port], timeout=1.0))
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].port, port)
            self.assertEqual(findings[0].state, "open")
        finally:
            srv.close()

    def test_render_markdown(self):
        rep = ReconReport(
            target="example.com",
            scanned_at="2026-12-16T00:00:00Z",
            subdomains=["api.example.com"],
            resolved_ips=["93.184.216.34"],
            open_ports=[PortFinding(port=443, state="open")],
            http_audits=[HttpAudit(url="https://example.com", status=200, missing_headers=["content-security-policy"])],
        )
        md = render_markdown(rep)
        self.assertIn("example.com", md)
        self.assertIn("content-security-policy", md)


if __name__ == "__main__":
    unittest.main()
