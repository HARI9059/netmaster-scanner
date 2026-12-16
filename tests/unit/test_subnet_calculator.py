
import unittest

from master_pentest.modules.subnet.calculator import calculate_subnet


class TestSubnetCalculator(unittest.TestCase):

    def test_ipv4_24(self):
        result = calculate_subnet("192.168.1.0/24")

        self.assertEqual(result.version, 4)
        self.assertEqual(result.total_addresses, 256)
        self.assertEqual(result.usable_hosts, 254)
        self.assertEqual(result.network_address, "192.168.1.0")
        self.assertEqual(result.broadcast_address, "192.168.1.255")
        self.assertEqual(result.first_address, "192.168.1.1")
        self.assertEqual(result.last_address, "192.168.1.254")

    def test_ipv6_64(self):
        result = calculate_subnet("2001:db8::/64")

        self.assertEqual(result.version, 6)
        self.assertEqual(result.prefix_length, 64)
        self.assertEqual(result.total_addresses, 2**64)
        self.assertIsNone(result.broadcast_address)
        self.assertIsNone(result.usable_hosts)

    def test_ipv4_30(self):
        result = calculate_subnet("192.168.1.0/30")

        self.assertEqual(result.total_addresses, 4)
        self.assertEqual(result.usable_hosts, 2)

    def test_single_ipv4_address(self):
        result = calculate_subnet("192.168.1.10/32")

        self.assertEqual(result.total_addresses, 1)
        self.assertEqual(result.usable_hosts, 1)

    def test_invalid_network(self):
        with self.assertRaises(ValueError):
            calculate_subnet("invalid-network")


if __name__ == "__main__":
    unittest.main()
