# SPDX-License-Identifier: BSD-3-Clause-CMU
# See COPYING file at the root of the distribution for more details.

package Cassandane::TestSuite::Cassandane::GenericListener;
use strict;
use warnings;
use experimental 'signatures';

use base qw(Cassandane::Unit::TestSuite);

use IO::Socket::IP;

use Cassandane::GenericListener;

sub _listen_on ($self, $host)
{
    my $sock = IO::Socket::IP->new(LocalHost => $host, Listen => 5)
        or die "Cannot listen on $host: $@";
    return $sock;
}

# Connect to a listening socket, and return both ends of the connection
sub _connect_to ($self, $listener)
{
    my $client = IO::Socket::IP->new(PeerHost => $listener->sockhost,
                                     PeerPort => $listener->sockport)
        or die "Cannot connect: $@";
    return ($client, $listener->accept());
}

sub _assert_listening ($self, $expected, $host, $port)
{
    my $listener = Cassandane::GenericListener->new(
        name => 'test', host => $host, port => $port,
    );
    $self->assert_num_equals($expected, $listener->is_listening());
}

sub _assert_states_on_port ($self, $expected, $port)
{
    my @found = Cassandane::GenericListener::_read_proc_inet(
        'inet', '/proc/net/tcp', ports => [ $port ],
    );
    $self->assert_cmp_deeply($expected, [ sort map {; $_->{state} } @found ]);
}

sub _assert_finds_listeners ($self, $use_proc_net)
{
    local $Cassandane::GenericListener::USE_PROC_NET = $use_proc_net;

    my @hosts = ('127.0.0.1');

    # there's often no IPv6 inside a container
    push @hosts, '::1' if eval { $self->_listen_on('::1') };

    foreach my $host (@hosts)
    {
        # more than one, so that ours isn't always the first in the table
        my @socks = map {; $self->_listen_on($host) } (1 .. 5);
        my @ports = map {; $_->sockport } @socks;
        my @conn = $self->_connect_to($socks[0]);

        $self->_assert_listening(1, $host, $_) for @ports;

        # a connection to the port remains, but nothing is listening
        close $_ for @socks;
        $self->_assert_listening(0, $host, $_) for @ports;
    }
}

# Whichever way is_listening would do it here
sub test_is_listening ($self)
{
    $self->_assert_finds_listeners($Cassandane::GenericListener::USE_PROC_NET);
}

# Linux has netstat, too, so this tests what other platforms use
sub test_is_listening__netstat ($self)
{
    $self->_assert_finds_listeners(0);
}

sub test_sockets_on_port ($self)
{
    return if !$Cassandane::GenericListener::USE_PROC_NET;

    my $sock = $self->_listen_on('127.0.0.1');
    my $port = $sock->sockport;
    $self->_assert_states_on_port(['LISTEN'], $port);

    # 01 is ESTABLISHED: only the accepted end is local to this port
    my @conn = $self->_connect_to($sock);
    $self->_assert_states_on_port(['01', 'LISTEN'], $port);
}

1;
