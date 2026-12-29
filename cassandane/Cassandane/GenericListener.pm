# SPDX-License-Identifier: BSD-3-Clause-CMU
# See COPYING file at the root of the distribution for more details.

package Cassandane::GenericListener;
use strict;
use warnings;

use Socket qw(inet_ntoa inet_ntop AF_INET6);

use Cassandane::Util::Log;
use Cassandane::PortManager;

sub new
{
    my ($class, %params) = @_;

    my $host = '127.0.0.1';
    $host = delete $params{host}
        if (exists $params{host});
    my $port = delete $params{port};
    my $config = delete $params{config};
    my $argv = delete $params{argv};
    my $name = delete $params{name};

    die "Unexpected parameters: " . join(" ", keys %params)
        if scalar %params;

    return bless
    {
        name => $name,
        host => $host,
        port => $port,
        config => $config,
        argv => $argv,
    }, $class;
}

sub set_config
{
    my ($self, $config) = @_;
    $self->{config} = $config;
}

# Return the host
sub host
{
    my ($self) = @_;
    return $self->{host};
}

# Return the port
sub port
{
    my ($self) = @_;

    $self->set_port($self->{port});

    return $self->{port};
}

sub set_port
{
    my ($self, $port) = @_;

    if (defined $port &&
        defined $self->{config})
    {
        # expand @basedir@ et al
        $port = $self->{config}->substitute($port);
    }

    $port ||= Cassandane::PortManager::alloc($self->host);
    $self->{port} = $port;
}

# Return a hash of parameters for connecting to the listener.
# These will ultimately go through to MessageStoreFactory::create.
sub connection_params
{
    my ($self, %params) = @_;

    $params{address_family} = $self->{address_family};
    $params{host} = $self->host();
    $params{port} = $self->port();
    $params{verbose} ||= get_verbose();
    return \%params;
}

sub address
{
    my ($self) = @_;
    my @parts;

    my $port = $self->port();
    if (defined $self->{host} && !($port =~ m/^\//))
    {
        # Cyrus uses the syntax '[ipv6address]:port' to specify
        # an IPv6 address (which will contain the : character)
        # as the host part.
        push(@parts, '[') if ($self->{host} =~ m/:/);
        push(@parts, $self->{host});
        push(@parts, ']') if ($self->{host} =~ m/:/);
        push(@parts, ':');
    }
    push(@parts, $port);
    return join('', @parts);
}

sub parse_address
{
    my ($s) = @_;
    my $host;
    my $port;

    if ($s =~ m/^\//)
    {
        # UNIX domain socket
        $port = $s;
    }
    if (!defined $port)
    {
        # syntax '[ipv6address]:port'
        ($host, $port) = ($s =~ m/^\[([^]]+)\]:([^:]+)$/);
    }
    if (!defined $port)
    {
        # syntax 'host:port'
        ($host, $port) = ($s =~ m/^([^:]+):([^:]+)$/);
    }
    if (!defined $port)
    {
        # syntax 'port'
        ($port) = ($s =~ m/^([^:]+)$/);
    }
    if (!defined $port)
    {
        die "Cannot parse \"$s\" as socket address"
    }

    return { host => $host, port => $port };
}

# On Linux, read the kernel's socket tables directly, rather than running
# netstat: these checks run several times per test, and forking a large Worker
# to run netstat each time is a noticeable share of the CPU used by a full run.
# Elsewhere, there is no /proc/net/tcp, so netstat it is.
our $USE_PROC_NET = $^O eq 'linux' && -r '/proc/net/tcp';

# Return the sockets of one address family.  To get only listening sockets, pass
# listening => 1.  If only some ports matter, pass ports => [...] to save work,
# but sockets on other ports may still be returned.
#
# Each socket is a hash: address_family, protocol ('tcp' or 'udp'), state
# ('LISTEN', or some other string), local_addr ('any', 'localhost', or numeric),
# and local_port (number or, for unix, the bound path).  From /proc, there's
# also an inode.  From netstat, unless listening was given, there's also a pid
# and cmd, if we have permission to see them.
sub _read_sockets
{
    my ($af, %only) = @_;

    return _read_netstat($af, %only) if !$USE_PROC_NET;
    return _read_proc($af, %only);
}

my %proc_reader = (
    inet  => sub { _read_proc_inet('inet',  '/proc/net/tcp', @_) },
    inet6 => sub { _read_proc_inet('inet6', '/proc/net/tcp6', @_) },
    unix  => \&_read_proc_unix,
);

sub _read_proc
{
    my ($af, %only) = @_;
    return $proc_reader{$af}->(%only);
}

my %local_addr_alias = (
    '0.0.0.0'   => 'any',
    '127.0.0.1' => 'localhost',
    '::'        => 'any',
    '::1'       => 'localhost',
);

# /proc/net/tcp and tcp6 print addresses as words of hex in host byte order.
#
# Sockets with no inode, which no process holds, are left out.  Under a full
# run the table holds thousands of these in TIME_WAIT, and decoding them all
# would cost more than running netstat.
#
# Even producing those lines is expensive for the kernel.  It lists listening
# sockets first, and generates the table only as it's read, so when only those
# are wanted, the sooner we stop reading, the less work it does.
sub _read_proc_inet
{
    my ($af, $file, %only) = @_;

    my $wanted_line;
    if ($only{ports}) {
        my $ports = join q{|}, map { sprintf '%04X', $_ } @{$only{ports}};
        $wanted_line = qr{^\s*[0-9]+: [0-9A-F]+:(?:$ports) };
    }

    # the kernel may have been booted without IPv6
    return if $af eq 'inet6' && !-e $file;

    open my $fh, '<', $file
        or die "Cannot open $file: $!";

    my $chunk = $only{listening} ? 128 : 65536;
    my $buf = '';
    my $next_line = sub {
        while (index($buf, "\n") < 0) {
            my $n = sysread($fh, $buf, $chunk, length $buf);
            die "Cannot read $file: $!" if !defined $n;
            return if !$n;
        }
        return substr($buf, 0, index($buf, "\n") + 1, '');
    };

    $next_line->();     # header

    my @sockets;
    while (defined(my $line = $next_line->()))
    {
        next if $wanted_line && $line !~ $wanted_line;

        my @f = split ' ', $line, 11;
        last if $only{listening} && $f[3] ne '0A';
        next if !$f[9];

        my ($hexaddr, $hexport) = split /:/, $f[1];
        my $addr = $af eq 'inet6'
            ? inet_ntop(AF_INET6, pack('L4', map { hex } unpack('(A8)4', $hexaddr)))
            : inet_ntoa(pack('L', hex $hexaddr));

        push @sockets, {
            address_family => $af,
            protocol => 'tcp',
            state => ($f[3] eq '0A' ? 'LISTEN' : $f[3]),
            local_addr => $local_addr_alias{$addr} // $addr,
            local_port => hex $hexport,
            inode => $f[9],
        };
    }

    return @sockets;
}

# Num RefCount Protocol Flags Type St Inode [Path]
sub _read_proc_unix
{
    my $file = '/proc/net/unix';

    open my $fh, '<', $file
        or die "Cannot open $file: $!";
    <$fh>;      # header

    my %protocol = ( '0001' => 'tcp', '0002' => 'udp' );
    my $SO_ACCEPTCON = 0x10000;

    my @sockets;
    while (my $line = <$fh>)
    {
        my @f = split ' ', $line;
        next unless defined $f[7];
        next unless $protocol{$f[4]};

        push @sockets, {
            address_family => 'unix',
            protocol => $protocol{$f[4]},
            state => ((hex($f[3]) & $SO_ACCEPTCON) ? 'LISTEN' : $f[5]),
            local_addr => 'any',
            local_port => $f[7],
            inode => $f[6],
        };
    }

    return @sockets;
}

# Map socket inodes to [ pid, command ] by looking through every process's
# open files.  Processes we can't inspect are skipped, as netstat -p does.
sub _socket_owners
{
    my (%want) = map { $_ => 1 } @_;
    my %owner;

    foreach my $fddir (glob '/proc/[0-9]*/fd')
    {
        my ($pid) = $fddir =~ m{^/proc/([0-9]+)/};
        opendir my $dh, $fddir or next;
        foreach my $fd (readdir $dh)
        {
            my $link = readlink "$fddir/$fd" // next;
            my ($inode) = $link =~ m/^socket:\[([0-9]+)\]$/ or next;
            next unless $want{$inode};

            my $cmd = '';
            if (open my $comm, '<', "/proc/$pid/comm") {
                chomp($cmd = <$comm> // '');
            }
            $owner{$inode} = [ $pid, $cmd ];
        }
    }

    return \%owner;
}

my %netstat_parse = (
    #     # netstat -ln -Ainet
    #     Active Internet connections (only servers)
    #     Proto Recv-Q Send-Q Local Address           Foreign Address State
    #     tcp        0      0 0.0.0.0:56686           0.0.0.0:* LISTEN
    #
    #     # netstat -lnp -Ainet
    #     Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
    #     tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      1058/sshd
    inet => sub
    {
        my ($line, $wantpid) = @_;

        my @a = split(/\s+/, $line);
        return unless scalar(@a) == 6 + ($wantpid ? 1 : 0);

        my ($addr, $port) = ($a[3] =~ m/^(.*):([0-9]+)$/);
        return unless defined $port;
        $addr = 'any' if ($addr eq '0.0.0.0');
        $addr = 'localhost' if ($addr eq '127.0.0.1');

        my $pid;
        my $cmd;
        ($pid, $cmd) = ($a[6] =~ m/^([0-9]+)\/(.*)$/) if ($wantpid);

        return {
            address_family => 'inet',
            protocol => $a[0],      # 'tcp'
            state => $a[5],         # 'LISTEN'
            local_addr => $addr,    # numeric
            local_port => $port,    # numeric
            pid => $pid,            # numeric or undef
            cmd => $cmd,            # string or undef
        };
    },

    #  # netstat -ln -Ainet6
    #  Active Internet connections (only servers)
    #  Proto Recv-Q Send-Q Local Address           Foreign Address         State
    #  tcp6       0      0 :::22                   :::*                    LISTEN
    #
    #  # netstat -lnp -Ainet6
    #  Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
    #  tcp6       0      0 :::22                   :::*                    LISTEN      1058/sshd
    inet6 => sub
    {
        my ($line, $wantpid) = @_;

        my @a = split(/\s+/, $line);
        return unless scalar(@a) == 6 + ($wantpid ? 1 : 0);

        my $prot = $a[0];       # tcp or tcp6
        $prot =~ s/6$//;

        my ($addr, $port) = ($a[3] =~ m/^(.*):([0-9]+)$/);
        return unless defined $port;
        $addr = 'any' if ($addr eq '::');
        $addr = 'localhost' if ($addr eq '::1');

        my $pid;
        my $cmd;
        ($pid, $cmd) = ($a[6] =~ m/^([0-9]+)\/(.*)$/) if ($wantpid);

        return {
            address_family => 'inet6',
            protocol => $prot,      # 'tcp'
            state => $a[5],         # 'LISTEN'
            local_addr => $addr,    # numeric
            local_port => $port,    # numeric
            pid => $pid,            # numeric or undef
            cmd => $cmd,            # string or undef
        };
    },

    #  # netstat -ln -Aunix
    #  Active UNIX domain sockets (only servers)
    #  Proto RefCnt Flags       Type       State         I-Node   Path
    #  unix  2      [ ACC ]     STREAM     LISTENING     7941     /var/run/dbus/system_bus_socket
    #
    #  # netstat -lnp -Aunix
    #  Active UNIX domain sockets (only servers)
    #  Proto RefCnt Flags       Type       State         I-Node   PID/Program name    Path
    #  unix  2      [ ACC ]     STREAM     LISTENING     13317    2016/gconf-helper   /tmp/orbit-gnb/linc-7e0-0-6044c14eae22e
    unix => sub
    {
        my ($line, $wantpid) = @_;

        # Compress the Flags field to eliminate spaces and make split()
        # return a predictable number of fields.
        $line =~ s/\[[^]]*\]/[]/;

        my @a = split(/\s+/, $line);
        return unless scalar(@a) == 7 + ($wantpid ? 1 : 0);

        my $state = $a[4];
        $state =~ s/^LISTENING$/LISTEN/;

        return if $a[0] ne 'unix';
        my $prot;
        $prot = 'tcp' if ($a[3] eq 'STREAM');
        $prot = 'udp' if ($a[3] eq 'DGRAM');
        return if !defined $prot;

        my $pid;
        my $cmd;
        ($pid, $cmd) = ($a[6] =~ m/^([0-9]+)\/(.*)$/) if ($wantpid);

        return {
            address_family => 'unix',
            protocol => $prot,      # 'tcp'
            state => $state,        # 'LISTEN'
            local_addr => 'any',
            local_port => $a[-1],   # bound socket path
            pid => $pid,            # numeric or undef
            cmd => $cmd,            # string or undef
        };
    },
);

sub _read_netstat
{
    my ($af, %only) = @_;

    # -l        listening ports only
    # -n        numeric output
    # -p        show pid & program, with a warning to stderr on Linux
    my $cmd = $only{listening} ? 'netstat -l -n' : 'netstat -np 2>/dev/null';

    open my $fh, '-|', $cmd
        or die "Cannot run netstat: $!";

    my @sockets;
    while (my $line = <$fh>)
    {
        chomp $line;
        push @sockets, $netstat_parse{$af}->($line, !$only{listening});
    }
    close $fh;

    return @sockets;
}

sub address_family
{
    my ($self) = @_;
    my $h = $self->host();
    my $p = $self->port();

    # port being a UNIX domain socket is ok
    return 'unix' if ($p =~ m/^\//);

    # otherwise, the port has to be numeric
    die "Sorry, the port \"$p\" must be a numeric TCP port or unix path"
        unless ($p =~ m/^\d+$/);

    # undefined host is ok = inet, IPADDR_ANY
    return 'inet' if !defined $h;
    # IPv4 address is ok
    return 'inet' if ($h =~ m/^\d+\.\d+\.\d+\.\d+$/);
    # full IPv6 address is ok
    return 'inet6' if ($h =~ m/^([[:xdigit:]]{1,4}::?)+[[:xdigit:]]{1,4}$/);
    # IPv6 forms xxxx::x and ::x are ok
    return 'inet6' if ($h =~ m/^[[:xdigit:]]{4}::[[:xdigit:]]{1,4}$/);
    return 'inet6' if ($h =~ m/^::[[:xdigit:]]{1,4}$/);
    # others, not so much
    die "Sorry, the host argument \"$h\" must be a numeric IPv4 or IPv6 address";
}

sub _is_listening_af
{
    my ($self, $af) = @_;

    my $host = $self->{host};
    $host = 'any' if !defined $host;
    $host = 'localhost' if $host eq '127.0.0.1';
    $host = 'localhost' if $host eq '::1';

    my $found = 0;
    foreach my $ii (_read_sockets($af, listening => 1))
    {
        next if ($ii->{protocol} ne 'tcp');
        next if ($ii->{state} ne 'LISTEN');
        next if ($ii->{local_port} ne "$self->{port}");
        next if ($ii->{local_addr} ne $host && $ii->{local_addr} ne 'any');
        $found = 1;
        last;
    }

    xlog "is_listening: service $self->{name} is " .
         "listening on " . $self->address()
        if ($found);

    return $found;
}

sub is_listening
{
    my ($self) = @_;

    my @afs;
    my $af = $self->address_family();
    push(@afs, $af);
    push(@afs, 'inet6')
        if ($af eq 'inet' && !defined $self->host());

    foreach my $af (@afs)
    {
        return 0 if (!$self->_is_listening_af($af));
    }
    return 1;
}

sub kill_processes_on_ports
{
    my (@ports) = @_;

    return if !scalar(@ports);
    xlog "checking for stray processes on ports: " . join(' ', @ports);

    my %portshash;
    map { $portshash{$_} = 1; } @ports;

    # We don't care about UNIX sockets here
    # although we probably should
    #
    # Listening sockets aren't checked either.
    my @found = grep {
        $portshash{$_->{local_port}} && $_->{state} ne 'LISTEN'
    } map { _read_sockets($_, ports => \@ports) } ('inet', 'inet6');

    return 0 if !@found;

    if ($USE_PROC_NET) {
        my $owner = _socket_owners(map { $_->{inode} } @found);
        $_->@{qw(pid cmd)} = ($owner->{$_->{inode}} // [])->@* for @found;
    }

    # we don't have permission, or there is no process, e.g. in TIME_WAIT state
    @found = grep { defined $_->{pid} } @found;

    foreach my $ii (@found)
    {
        xlog "ERROR!! killing stray process $ii->{cmd} on port $ii->{local_port}";
        Cassandane::Instance::_stop_pid($ii->{pid});
    }
    return scalar(@found);
}

sub describe
{
    my ($self) = @_;

    printf "%s listening on %s\n",
            $self->{name},
            $self->address();
}

sub set_argv
{
    my ($self, @args) = @_;
    $self->{argv} = [ @args ];
}

sub get_argv
{
    my ($self) = @_;

    my $aa = $self->{argv};
    die "No command" if (!defined $aa);
    my @argv;

    if (ref $aa eq 'CODE')
    {
        @argv = $aa->($self);
    }
    elsif (ref $aa eq 'ARRAY')
    {
        @argv = @$aa;
    }
    else
    {
        die "Unexpected command type";
    }

    map { $_ = $self->{config}->substitute($_); } @argv;

    return @argv;
}

1;
