#!/usr/bin/env python3
from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import Node
from mininet.cli import CLI
from mininet.log import setLogLevel, info

class LinuxRouter(Node):
    def config(self, **params):
        super().config(**params)
        self.cmd("sysctl -w net.ipv4.ip_forward=1")
    def terminate(self):
        self.cmd("sysctl -w net.ipv4.ip_forward=0")
        super().terminate()

class IPv4FragTopo(Topo):
    def build(self):
        r1 = self.addNode("r1", cls=LinuxRouter, ip="10.10.1.1/24")
        h1 = self.addHost("h1", ip="10.10.1.2/24", defaultRoute="via 10.10.1.1")
        h2 = self.addHost("h2", ip="10.10.2.2/24", defaultRoute="via 10.10.2.1")
        self.addLink(h1, r1, intfName2="r1-eth1", params2={"ip": "10.10.1.1/24"})
        self.addLink(h2, r1, intfName2="r1-eth2", params2={"ip": "10.10.2.1/24"})

if __name__ == "__main__":
    setLogLevel("info")
    net = Mininet(topo=IPv4FragTopo(), controller=None)
    net.start()
    net["r1"].cmd("ip link set r1-eth2 mtu 68")
    info("*** Router r1-eth2 MTU=68B aktif.\n")
    CLI(net)
    net.stop()
