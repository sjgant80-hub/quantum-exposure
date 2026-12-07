#!/usr/bin/env perl
# lint_commands.pl - fail the build if a shell script in the repo calls a
# tool from the banned list. We only look at the text of the scripts.
use strict;
use warnings;
use File::Find;

my @BANNED = qw(md5sum sha1sum openssl-enc crypt-legacy rc4tool);
my $re = join '|', map { quotemeta } @BANNED;

my $bad = 0;
find(
    sub {
        return unless /\.sh$/;
        open my $fh, '<', $_ or die "cannot open $File::Find::name: $!";
        while (my $line = <$fh>) {
            next if $line =~ /^\s*#/;
            if ($line =~ /\b($re)\b/) {
                print "$File::Find::name:$.: uses banned tool '$1'\n";
                $bad++;
            }
        }
        close $fh;
    },
    shift // 'scripts'
);

print $bad ? "FAILED: $bad violation(s)\n" : "ok\n";
exit($bad ? 1 : 0);
