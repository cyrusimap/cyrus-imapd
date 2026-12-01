#!perl
# SPDX-License-Identifier: BSD-3-Clause-CMU
# See COPYING file at the root of the distribution for more details.

use v5.28;
use warnings;
use experimental 'signatures';

use Cyrus::IMAP::Admin;
use Encode qw(decode encode);
use Getopt::Long;
use MIME::Base64 qw(decode_base64 encode_base64);
use Pod::Usage;
use Unicode::Normalize qw(NFC);

binmode STDOUT, ':encoding(UTF-8)';
binmode STDERR, ':encoding(UTF-8)';

my %opt = (port => 143, auth => 'PLAIN');
GetOptions(\%opt,
           'user|u=s', 'password|w=s', 'auth|a=s', 'port|p=i',
           'dry-run|n', 'help|h')
    or pod2usage(2);
pod2usage(-verbose => 1, -exitval => 0) if $opt{help};
my $server = shift @ARGV or pod2usage(2);
pod2usage(2) if @ARGV || !defined $opt{user};

if (!defined $opt{password}) {
    print STDERR "Password: ";
    system('stty', '-echo') if -t STDIN;
    chomp($opt{password} = <STDIN> // '');
    system('stty', 'echo') if -t STDIN;
    print STDERR "\n";
}

# Modified UTF-7 (RFC 3501, Section 5.1.3) to and from Perl characters
sub utf7_decode ($s) {
    $s =~ s{&([^-]*)-}{
        my $b64 = $1 =~ tr{,}{/}r;
        $b64 eq '' ? '&'
                   : decode('UTF-16BE', decode_base64(
                         $b64 . '=' x ((4 - length($b64) % 4) % 4)))
    }ge;
    return $s;
}

sub utf7_encode ($s) {
    my $out = '';
    for my $run ($s =~ m/([\x20-\x7e]+|[^\x20-\x7e]+)/g) {
        if ($run =~ m/^[\x20-\x7e]/) {
            $out .= $run =~ s/&/&-/gr;
        }
        else {
            my $b64 = encode_base64(encode('UTF-16BE', $run), '') =~ s/=+$//r;
            $out .= '&' . ($b64 =~ tr{/}{,}r) . '-';
        }
    }
    return $out;
}

sub connect_as ($authz = undef) {
    my $imap = Cyrus::IMAP::Admin->new($server, $opt{port})
        or die "nfdtwins: can't connect to $server\n";
    $imap->authenticate(-user => $opt{user},
                        -password => $opt{password},
                        -mechanism => $opt{auth},
                        (defined $authz ? (-authz => $authz) : ()))
        or die "nfdtwins: can't authenticate as $opt{user}"
             . (defined $authz ? " for $authz" : '') . "\n";
    return $imap;
}

# The prefix and separator of the personal namespace
sub personal_namespace ($imap) {
    my ($prefix, $sep);
    $imap->addcallback({ -trigger => 'NAMESPACE',
                         -callback => sub (%d) {
                             ($prefix, $sep) =
                                 $d{-text} =~ m/^\(\("([^"]*)" "\\?(.)"\)/;
                         } });
    $imap->send('', '', 'NAMESPACE');
    $imap->addcallback({ -trigger => 'NAMESPACE' });
    die "nfdtwins: no personal namespace\n" if !defined $prefix;
    return ($prefix, $sep);
}

my $admin = connect_as();

# Find the mailboxes, keyed by parent and the NFC form of their last level
my (%sibling, %children, %taken, $sep);
for my $info ($admin->listmailbox('*', '')) {
    my ($name, $attrs, $thissep) = @$info;
    $sep //= $thissep;

    my ($path, $domain) = ($name, '');
    ($path, $domain) = ($1, $2) if $name =~ m/^(.*)(\@[^\@\Q$sep\E]+)$/;

    my @levels = map { utf7_decode($_) } split /\Q$sep\E/, $path;
    my $leaf = pop @levels;
    my $key = join("\0", $domain, @levels, NFC($leaf));
    my $mbox = {
        parents => \@levels,
        leaf => $leaf,
        domain => $domain,
        noselect => scalar($attrs =~ m/\\(?:Noselect|NonExistent)/i),
    };

    $taken{$key} = 1;
    push $sibling{$key}->@*, $mbox;
    push $children{join("\0", $domain, @levels)}->@*, $mbox;
}

sub levels_of ($mbox) { return ($mbox->{parents}->@*, $mbox->{leaf}) }

# Of each group of twins, keep the one in NFC (or else the first) and
# rename the rest, deepest first so that no name changes underneath
my @renames;
for my $key (keys %sibling) {
    # an intermediate left with no children has nothing to rename
    my @twins = grep {
        !$_->{noselect}
        || $children{join("\0", $_->{domain}, levels_of($_))}
    } $sibling{$key}->@*;
    @twins = sort { ($b->{leaf} eq NFC($b->{leaf}))
                        <=> ($a->{leaf} eq NFC($a->{leaf}))
                    || $a->{leaf} cmp $b->{leaf} } @twins;
    next if @twins < 2;
    shift @twins;

    for my $twin (@twins) {
        my $base = NFC($twin->{leaf});
        my ($newleaf, $newkey);
        for (my $n = 2; ; $n++) {
            $newleaf = "$base ($n)";
            $newkey = join("\0", $twin->{domain}, $twin->{parents}->@*,
                           $newleaf);
            last if !$taken{$newkey};
        }
        $taken{$newkey} = 1;
        push @renames, [ $twin, $newleaf ];
    }
}
@renames = sort { $b->[0]{parents}->@* <=> $a->[0]{parents}->@* } @renames;

my $failed = 0;
my (%owner_conn, %owner_ns);

# Rename the mailbox at @$old to @$new (both lists of levels, in Perl
# characters), as its owner so that RENAME moves the owner's subscriptions
sub rename_levels ($domain, $old, $new) {
    my ($imap, $from, $to, $osep);
    if (@$old >= 3 && $old->[0] eq 'user') {
        my $owner = $old->[1] . $domain;
        $imap = $owner_conn{$owner} //= connect_as($owner);
        $owner_ns{$owner} //= [ personal_namespace($imap) ];
        (my $prefix, $osep) = $owner_ns{$owner}->@*;
        $from = $prefix . join($osep, map { utf7_encode($_) } @$old[2 .. $#$old]);
        $to = $prefix . join($osep, map { utf7_encode($_) } @$new[2 .. $#$new]);
    }
    else {
        $imap = $admin;
        $from = join($sep, map { utf7_encode($_) } @$old) . $domain;
        $to = join($sep, map { utf7_encode($_) } @$new) . $domain;
    }

    # RENAME leaves subscriptions alone, so move the owner's ourselves
    my @subs;
    if (defined $osep) {
        @subs = grep { $_ eq $from || index($_, "$from$osep") == 0 }
                map { $_->[0] }
                $imap->listmailbox("$from*", '', { '-sel-subscribed' => 1 });
    }

    if (!$imap->renamemailbox($from, $to)) {
        print STDERR "nfdtwins: can't rename ", join($sep, @$old), $domain,
                     ": ", $imap->error, "\n";
        return 0;
    }

    my $ok = 1;
    for my $sub (@subs) {
        my $newsub = $to . substr($sub, length $from);
        if (!$imap->subscribemailbox($newsub)
            || !$imap->unsubscribemailbox($sub))
        {
            print STDERR "nfdtwins: can't move the subscription to ",
                         utf7_decode($sub), ": ", $imap->error, "\n";
            $ok = 0;
        }
    }
    return $ok;
}

# An intermediate can't be renamed itself, so rename its nearest
# descendants that are mailboxes, and their subtrees with them
sub rename_tree ($mbox, $new) {
    return rename_levels($mbox->{domain}, [ levels_of($mbox) ], $new)
        if !$mbox->{noselect};

    my $ok = 1;
    my $key = join("\0", $mbox->{domain}, levels_of($mbox));
    for my $child (($children{$key} // [])->@*) {
        $ok = rename_tree($child, [ @$new, $child->{leaf} ]) && $ok;
    }
    return $ok;
}

for my $rename (@renames) {
    my ($twin, $newleaf) = @$rename;
    my @new = ($twin->{parents}->@*, $newleaf);
    my $shown = join($sep, levels_of($twin)) . $twin->{domain} . ' -> '
              . join($sep, @new) . $twin->{domain};

    if ($opt{'dry-run'}) {
        print "would rename $shown\n";
        next;
    }

    if (rename_tree($twin, \@new)) {
        print "renamed $shown\n";
    }
    else {
        $failed = 1;
    }
    $twin->{leaf} = $newleaf;
}

exit $failed;

__END__

=for pod2rst .. DO NOT EDIT nfdtwins.rst: Autogenerated by tools/perl2rst from perl/imap/nfdtwins.pl

=for pod2rst .. cyrusman:: nfdtwins(8)

=for pod2rst .. _imap-reference-manpages-systemcommands-nfdtwins:

=head1 NAME

nfdtwins - rename mailboxes whose names differ from a sibling's only in
Unicode normalization form

=head1 SYNOPSIS

nfdtwins B<--user>=I<admin> [B<--password>=I<password>]
[B<--auth>=I<mechanism>] [B<--port>=I<port>] [B<--dry-run>] I<server>

nfdtwins B<--help>

=head1 DESCRIPTION

A mailbox created over IMAP UTF-7 by an older client can have a name that
isn't in Unicode Normalization Form C (NFC).  Cyrus finds such a mailbox by
any normalization form of its name, but a server that didn't could get a
second mailbox with the NFC form of the same name.  Both are listed, and
they look identical.

B<nfdtwins> renames all but one of each such group of siblings, keeping
the one whose name is in NFC.  Each other one gets the NFC form of its
name followed by " (2)", or the first such number that is free, and keeps
its messages, subfolders and metadata.  A twin that exists only as an
intermediate, with no mailbox of its own, is renamed by renaming each of
its children.

It renames each personal mailbox as its owner, and moves the owner's
subscriptions to it and its children to the new names.  It renames a
shared mailbox as the admin.  Other users' subscriptions keep the old
names.

=head1 OPTIONS

=over 4

=item B<-u> I<admin>, B<--user>=I<admin>

An admin user, who also must be allowed to authorize as each mailbox
owner.

=item B<-w> I<password>, B<--password>=I<password>

The admin's password.  Without it, B<nfdtwins> asks for it.

=item B<-a> I<mechanism>, B<--auth>=I<mechanism>

The SASL mechanism, PLAIN by default.  It must support an authorization
identity.

=item B<-p> I<port>, B<--port>=I<port>

The IMAP port, 143 by default.

=item B<-n>, B<--dry-run>

List the renames without making them.

=back

=head1 EXIT STATUS

0 if every twin was renamed, 1 if any could not be.

=cut
