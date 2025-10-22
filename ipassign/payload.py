import socket
import struct

from .enums import acknowledgements
from .utils import validate_ip_addr, validate_mac_addr


class Configuration:
    """An IcePap IPAssign Configuration payload is either a device's current
    network configuration, or one it should apply.
    The payload has the following structure:

        [icepap id]    # 6 bytes, 6 x uint8
        [ip address]   # 4 bytes, uint32, little endian
        [broadcast]    # ditto
        [netmask]      # ditto
        [gateway]      # ditto
        [mac address]  # 6 bytes, 6 x uint8
        [flags]        # 2 bytes, uint32
        [hostname]     # 24 bytes, ascii string

    [icepap id] is the mac address of the device providing or applying the
                config.
    [ip address] is this configuration's address.
    [broadcast] is this configuration's broadcast address.
    [netmask] is this configuration's netmask.
    [gateway] is this configuration's gateway address.
    [mac address] is this configuration's mac address.
    [flags] are the actions the device should do upon applying a new
            configuration.
    [hostname] is this configuration's hostname.

    The device can be asked to perform one of three actions upon applying a new
    configuration. These are set in the [flags] field and are:
        reboot (first bit set);
        dynamically apply the changes (second bit set);
        write them to flash (third bit set).
    """

    def __init__(self, target_id, ip, bc, nm, gw, mac, hostname, reboot=False, dynamic=False, flash=False):
        """TODO: Implement this function"""
        self.target_id = target_id
        self.ip = ip
        self.bc = bc
        self.nm = nm
        self.gw = gw
        self.mac = mac
        self.hostname = hostname
        self.reboot = reboot
        self.dynamic = dynamic
        self.flash = flash

    @property
    def target_id(self):
        """TODO: Implement this function"""
        return self._target_id

    @target_id.setter
    def target_id(self, val):
        """TODO: Implement this function"""
        self._target_id = validate_mac_addr(val)

    @property
    def mac(self):
        """TODO: Implement this function"""
        return self._mac

    @mac.setter
    def mac(self, val):
        """TODO: Implement this function"""
        self._mac = validate_mac_addr(val)

    @property
    def ip(self):
        """TODO: Implement this function"""
        return self._ip

    @ip.setter
    def ip(self, val):
        """TODO: Implement this function"""
        self._ip = validate_ip_addr(val)

    @property
    def bc(self):
        """TODO: Implement this function"""
        return self._bc

    @bc.setter
    def bc(self, val):
        """TODO: Implement this function"""
        self._bc = validate_ip_addr(val)

    @property
    def nm(self):
        """TODO: Implement this function"""
        return self._nm

    @nm.setter
    def nm(self, val):
        """TODO: Implement this function"""
        self._nm = validate_ip_addr(val)

    @property
    def gw(self):
        """TODO: Implement this function"""
        return self._gw

    @gw.setter
    def gw(self, val):
        """TODO: Implement this function"""
        self._gw = validate_ip_addr(val)

    @property
    def hostname(self):
        """TODO: Implement this function"""
        return self._hostname

    @hostname.setter
    def hostname(self, val):
        """TODO: Implement this function"""
        if len(val) > 24:
            raise ValueError("Hostname cannot be longer than 24 characters")
        self._hostname = val

    @classmethod
    def from_bytes(cls, barray):
        """TODO: Implement this function"""
        # Parse target_id (6 bytes)
        target_id_bytes = barray[0:6]
        target_id = ':'.join(f'{b:02x}' for b in target_id_bytes)
        
        # Parse IP addresses (4 bytes each, little endian)
        ip_int = struct.unpack('<I', barray[6:10])[0]
        ip = socket.inet_ntoa(struct.pack('!I', ip_int))
        
        bc_int = struct.unpack('<I', barray[10:14])[0]
        bc = socket.inet_ntoa(struct.pack('!I', bc_int))
        
        nm_int = struct.unpack('<I', barray[14:18])[0]
        nm = socket.inet_ntoa(struct.pack('!I', nm_int))
        
        gw_int = struct.unpack('<I', barray[18:22])[0]
        gw = socket.inet_ntoa(struct.pack('!I', gw_int))
        
        # Parse MAC address (6 bytes)
        mac_bytes = barray[22:28]
        mac = ':'.join(f'{b:02x}' for b in mac_bytes)
        
        # Parse flags (4 bytes)
        flags = struct.unpack('<I', barray[28:32])[0]
        reboot = bool(flags & 0x01)
        dynamic = bool(flags & 0x02)
        flash = bool(flags & 0x04)
        
        # Parse hostname (24 bytes)
        hostname_bytes = barray[32:56]
        hostname = hostname_bytes.rstrip(b'\x00').decode('ascii')
        
        return cls(target_id, ip, bc, nm, gw, mac, hostname, reboot, dynamic, flash)

    def to_bytes(self):
        """TODO: Implement this function"""
        ret = b''
        
        # target_id (6 bytes)
        target_id_bytes = bytes(int(x, 16) for x in self.target_id.split(':'))
        ret += target_id_bytes
        
        # IP addresses (4 bytes each, little endian)
        ip_int = struct.unpack('!I', socket.inet_aton(self.ip))[0]
        ret += struct.pack('<I', ip_int)
        
        bc_int = struct.unpack('!I', socket.inet_aton(self.bc))[0]
        ret += struct.pack('<I', bc_int)
        
        nm_int = struct.unpack('!I', socket.inet_aton(self.nm))[0]
        ret += struct.pack('<I', nm_int)
        
        gw_int = struct.unpack('!I', socket.inet_aton(self.gw))[0]
        ret += struct.pack('<I', gw_int)
        
        # MAC address (6 bytes)
        mac_bytes = bytes(int(x, 16) for x in self.mac.split(':'))
        ret += mac_bytes
        
        # Flags (4 bytes)
        flags = 0
        if self.reboot:
            flags |= 0x01
        if self.dynamic:
            flags |= 0x02
        if self.flash:
            flags |= 0x04
        ret += struct.pack('<I', flags)
        
        # Hostname (24 bytes)
        hostname_bytes = self.hostname.encode('ascii')
        ret += hostname_bytes
        ret += b'\x00' * (24 - len(hostname_bytes))
        
        return ret

    def __str__(self):
        """TODO: Implement this function"""
        flags = ''
        if self.reboot:
            flags += ' reboot'
        if self.dynamic:
            flags += ' dynamic'
        if self.flash:
            flags += ' flash'
        
        return f"""[configuration]
    [target id]   = {self.target_id}
    [ip address]  = {self.ip}
    [broadcast]   = {self.bc}
    [netmask]     = {self.nm}
    [gateway]     = {self.gw}
    [mac address] = {self.mac}
    [flags]       ={flags}
    [hostname]    = {self.hostname}"""

    def __repr__(self):
        """TODO: Implement this function"""
        return f'Configuration.from_bytes({self.to_bytes()!r})'

    def __eq__(self, other):
        """TODO: Implement this function"""
        if isinstance(other, Configuration):
            return self.to_bytes() == other.to_bytes()
        return self.to_bytes() == other

    def __len__(self):
        """TODO: Implement this function"""
        return len(self.to_bytes())


class Acknowledgement:
    """An acknowledgment payload has the following structure:

        [packet number] # 2 bytes, uint16
        [error code]    # 2 bytes, uint16

    [packet number] is the packet number refering to the acknowledge packet.
                    If a configuration packet was sent with packet number 5, it
                    is then possible to check that the settings match the ones
                    in the packet of that packet.
    [error code] is a status code of having applied the received settings.
    """
    def __init__(self, packno=0, code=0):
        self.packet_number = packno
        if not isinstance(code, acknowledgements):
            code = acknowledgements(code)
        self.code = code

    @classmethod
    def from_bytes(cls, barray):
        packno, code = struct.unpack('HH', barray)
        return Acknowledgement(packno, code)

    def to_bytes(self):
        return struct.pack('HH', self.packet_number, self.code.value)

    def __str__(self):
        return f"""[acknowledgement]
    [to packet] = {self.packet_number}
    [code]      = {self.code.name} [{hex(self.code.value)}]"""

    def __repr__(self):
        return f'Acknowledgement.from_bytes("{self.to_bytes()}")'

    def __eq__(self, other):
        if isinstance(other, Acknowledgement):
            other = other.to_bytes()
        return self.to_bytes() == other

    def __len__(self):
        return len(self.to_bytes())
