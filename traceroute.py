import util
# Your program should send TTLs in the range [1, TRACEROUTE_MAX_TTL] inclusive.
# Technically IPv4 supports TTLs up to 255, but in practice this is excessive.
# Most traceroute implementations cap at approximately 30.  The unit tests
# assume you don't change this number.
TRACEROUTE_MAX_TTL = 30

# Cisco seems to have standardized on UDP ports [33434, 33464] for traceroute.
# While not a formal standard, it appears that some routers on the internet
# will only respond with time exceeeded ICMP messages to UDP packets send to
# those ports.  Ultimately, you can choose whatever port you like, but that
# range seems to give more interesting results.
TRACEROUTE_PORT_NUMBER = 33434  # Cisco traceroute port number.

# Sometimes packets on the internet get dropped.  PROBE_ATTEMPT_COUNT is the
# maximum number of times your traceroute function should attempt to probe a
# single router before giving up and moving on.
PROBE_ATTEMPT_COUNT = 3

class IPv4:
    # Each member below is a field from the IPv4 packet header.  They are
    # listed below in the order they appear in the packet.  All fields should
    # be stored in host byte order.
    #
    # You should only modify the __init__() method of this class.
    version: int
    header_len: int  # Note length in bytes, not the value in the packet.
    tos: int         # Also called DSCP and ECN bits (i.e. on wikipedia).
    length: int      # Total length of the packet.
    id: int
    flags: int
    frag_offset: int
    ttl: int
    proto: int
    cksum: int
    src: str
    dst: str

    def __init__(self, buffer: bytes):
        bitstring = ''.join(format(byte, '08b') for byte in [*buffer])

        self.version = int(bitstring[0 : 4], 2)
        self.header_len = int(bitstring[4 : 8], 2) * 4
        self.tos = int(bitstring[8 : 16], 2)
        self.length = int(bitstring[16 : 32], 2)
        self.id = int(bitstring[32 : 48], 2)
        self.flags = int(bitstring[48 : 51], 2)
        self.frag_offset = int(bitstring[51 : 64], 2)
        self.ttl = int(bitstring[64 : 72], 2)
        self.proto = int(bitstring[72: 80], 2)
        self.cksum = int(bitstring[80: 96], 2)

        s, d = [], []
        for i in range(96, 128, 8):
            s.append(str(int(bitstring[i:i+8], 2)))
        self.src = '.'.join(s)
        
        for i in range(128, 160, 8):
            d.append(str(int(bitstring[i:i+8], 2)))
        self.dst = '.'.join(d)
        

    def __str__(self) -> str:
        return f"IPv{self.version} (tos 0x{self.tos:x}, ttl {self.ttl}, " + \
            f"id {self.id}, flags 0x{self.flags:x}, " + \
            f"ofsset {self.frag_offset}, " + \
            f"proto {self.proto}, header_len {self.header_len}, " + \
            f"len {self.length}, cksum 0x{self.cksum:x}) " + \
            f"{self.src} > {self.dst}"


class ICMP:
    # Each member below is a field from the ICMP header.  They are listed below
    # in the order they appear in the packet.  All fields should be stored in
    # host byte order.
    #
    # You should only modify the __init__() function of this class.
    type: int
    code: int
    cksum: int

    def __init__(self, buffer: bytes):
        if len(buffer) < 4:
            raise ValueError("truncated ICMP header")
        self.type = buffer[0]
        self.code = buffer[1]
        self.cksum = int.from_bytes(buffer[2:4], "big")


    def __str__(self) -> str:
        return f"ICMP (type {self.type}, code {self.code}, " + \
            f"cksum 0x{self.cksum:x})"


class UDP:
    # Each member below is a field from the UDP header.  They are listed below
    # in the order they appear in the packet.  All fields should be stored in
    # host byte order.
    #
    # You should only modify the __init__() function of this class.
    src_port: int
    dst_port: int
    len: int
    cksum: int

    def __init__(self, buffer: bytes):
        if len(buffer) < 8:
            raise ValueError("truncated UDP header")
        self.src_port = int.from_bytes(buffer[0:2], "big")
        self.dst_port = int.from_bytes(buffer[2:4], "big")
        self.len = int.from_bytes(buffer[4:6], "big")
        self.cksum = int.from_bytes(buffer[6:8], "big")

    def __str__(self) -> str:
        return f"UDP (src_port {self.src_port}, dst_port {self.dst_port}, " + \
            f"len {self.len}, cksum 0x{self.cksum:x})"

ICMP_TYPE_TIME_EXCEEDED = 11
ICMP_CODE_TTL_EXPIRED = 0
ICMP_TYPE_DEST_UNREACHABLE = 3
IPPROTO_ICMP = 1
IPPROTO_UDP = 17
_RUN_COUNTER = 0


def _parse_valid_icmp_response(buf: bytes):
    """Parse and validate an ICMP response packet.

    Returns a tuple: (icmp_type, original_dst_ip, original_udp_dst_port)
    or None if packet should be ignored.
    """
    try:
        outer_ip = IPv4(buf)
    except ValueError:
        return None

    if outer_ip.version != 4:
        return None
    if outer_ip.length < outer_ip.header_len or outer_ip.length > len(buf):
        return None
    if outer_ip.proto != IPPROTO_ICMP:
        return None

    packet_end = outer_ip.length
    icmp_start = outer_ip.header_len
    if packet_end < icmp_start + 8:
        return None

    try:
        icmp = ICMP(buf[icmp_start:icmp_start + 8])
    except ValueError:
        return None

    if icmp.type not in (ICMP_TYPE_TIME_EXCEEDED, ICMP_TYPE_DEST_UNREACHABLE):
        return None
    if icmp.type == ICMP_TYPE_TIME_EXCEEDED and icmp.code != ICMP_CODE_TTL_EXPIRED:
        return None

    inner_ip_start = icmp_start + 8
    if packet_end < inner_ip_start + 20:
        return None

    try:
        inner_ip = IPv4(buf[inner_ip_start:packet_end])
    except ValueError:
        return None

    if inner_ip.version != 4:
        return None
    if inner_ip.proto != IPPROTO_UDP:
        return None

    inner_udp_start = inner_ip_start + inner_ip.header_len
    if packet_end < inner_udp_start + 8:
        return None

    try:
        inner_udp = UDP(buf[inner_udp_start:inner_udp_start + 8])
    except ValueError:
        return None

    return (icmp.type, inner_ip.dst, inner_udp.dst_port)

def traceroute(sendsock: util.Socket, recvsock: util.Socket, ip: str) \
        -> list[list[str]]:
    """ Run traceroute and returns the discovered path.

    Calls util.print_result() on the result of each TTL's probes to show
    progress.

    Arguments:
    sendsock -- This is a UDP socket you will use to send traceroute probes.
    recvsock -- This is the socket on which you will receive ICMP responses.
    ip -- This is the IP address of the end host you will be tracerouting.

    Returns:
    A list of lists representing the routers discovered for each ttl that was
    probed.  The ith list contains all of the routers found with TTL probe of
    i+1.   The routers discovered in the ith list can be in any order.  If no
    routers were found, the ith list can be empty.  If `ip` is discovered, it
    should be included as the final element in the list.
    """
    path = []
    global _RUN_COUNTER
    probe_window_size = TRACEROUTE_MAX_TTL * PROBE_ATTEMPT_COUNT
    max_windows = max(1, (65535 - TRACEROUTE_PORT_NUMBER + 1) // probe_window_size)
    window = _RUN_COUNTER % max_windows
    _RUN_COUNTER += 1
    run_port_base = TRACEROUTE_PORT_NUMBER + window * probe_window_size

    for ttl in range(1, TRACEROUTE_MAX_TTL + 1):
        sendsock.set_ttl(ttl)
        routers = []
        routers_seen = set()
        reached_destination = False

        ttl_probe_ports = set()
        for attempt in range(PROBE_ATTEMPT_COUNT):
            probe_port = run_port_base + (ttl - 1) * PROBE_ATTEMPT_COUNT + attempt
            ttl_probe_ports.add(probe_port)
            sendsock.sendto(b"cs168", (ip, probe_port))

        matched_probe_ports = set()
        while len(matched_probe_ports) < PROBE_ATTEMPT_COUNT:
            if not recvsock.recv_select():
                break

            buf, sender = recvsock.recvfrom()
            parsed = _parse_valid_icmp_response(buf)
            if parsed is None:
                continue

            icmp_type, original_dst_ip, original_udp_dst_port = parsed

            if original_dst_ip != ip:
                continue
            if original_udp_dst_port not in ttl_probe_ports:
                continue
            if original_udp_dst_port in matched_probe_ports:
                continue

            matched_probe_ports.add(original_udp_dst_port)
            router_ip = sender[0]
            if router_ip not in routers_seen:
                routers_seen.add(router_ip)
                routers.append(router_ip)

            if icmp_type == ICMP_TYPE_DEST_UNREACHABLE and router_ip == ip:
                reached_destination = True

        util.print_result(routers, ttl)
        path.append(routers)
        if reached_destination:
            break

    return path
            

if __name__ == '__main__':
    args = util.parse_args()
    ip_addr = util.gethostbyname(args.host)
    print(f"traceroute to {args.host} ({ip_addr})")
    traceroute(util.Socket.make_udp(), util.Socket.make_icmp(), ip_addr)
