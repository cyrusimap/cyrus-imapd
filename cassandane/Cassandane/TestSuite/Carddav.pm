# SPDX-License-Identifier: BSD-3-Clause-CMU
# See COPYING file at the root of the distribution for more details.

package Cassandane::TestSuite::Carddav;
use strict;
use warnings;
use DateTime;
use JSON::XS;
use Net::DAVTalk 0.24;
use Net::CardDAVTalk 0.11;
use Text::JSContact 0.01 qw(vcard_to_jscontact);
use Data::Dumper;
use Data::GUID qw(guid_string);
use XML::Spice;
use XML::Simple;

use base qw(Cassandane::Unit::TestSuite::Cyrus);
use Cassandane::Util::CRLF;
use Cassandane::Util::Log;

sub new
{
    my $class = shift;

    my $config = Cassandane::Config->default()->clone();
    $config->set(caldav_realm => 'Cassandane');
    $config->set(httpmodules => 'carddav caldav dblookup');
    $config->set(httpallowcompress => 'no');
    $config->set(vcard_max_size => 100000);

    my $self = $class->SUPER::new({
        adminstore => 1,
        config => $config,
        services => ['imap', 'http'],
    }, @_);

    $self->needs('component', 'httpd');
    return $self;
}

sub set_up
{
    my ($self) = @_;
    $self->SUPER::set_up();
    $ENV{DEBUGDAV} = 1;
}

sub tear_down
{
    my ($self) = @_;
    $self->SUPER::tear_down();
}

use Cassandane::Tiny::Loader;

1;
