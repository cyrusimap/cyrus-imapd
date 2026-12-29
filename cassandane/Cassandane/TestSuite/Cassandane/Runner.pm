# SPDX-License-Identifier: BSD-3-Clause-CMU
# See COPYING file at the root of the distribution for more details.

package Cassandane::TestSuite::Cassandane::Runner;
use strict;
use warnings;
use experimental 'signatures';

use base qw(Cassandane::Unit::TestSuite);

use Cassandane::Unit::Runner;

# Never run, only put in order.  It's a Cyrus suite because that's what lets a
# test have attributes.
{
    package Cassandane::TestSuite::Cassandane::Runner::Fixture;
    use base qw(Cassandane::Unit::TestSuite::Cyrus);

    sub test_apple { }
    sub test_mango :StartEarly { }
    sub test_peach :NoCheckSyslog { }
    sub test_plum :NoCheckSyslog :StartEarly { }
}

sub _assert_run_order ($self, $planned, $expected)
{
    my $suite = 'Cassandane::TestSuite::Cassandane::Runner::Fixture';
    my @witems = map {; { suite => $suite, testname => $_ } } @$planned;

    my @got = Cassandane::Unit::Runner::_in_run_order(@witems);
    $self->assert_cmp_deeply($expected, [ map {; $_->{testname} } @got ]);
}

sub test_run_order ($self)
{
    $self->_assert_run_order([], []);
    $self->_assert_run_order([qw(apple peach)], [qw(apple peach)]);
    $self->_assert_run_order([qw(apple mango peach plum)],
                             [qw(mango plum apple peach)]);
    # a suite that lists its own tests has no sub for each one
    $self->_assert_run_order([qw(t:not:a:sub plum)], [qw(plum t:not:a:sub)]);
}

1;
