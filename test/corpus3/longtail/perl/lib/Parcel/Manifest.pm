package Parcel::Manifest;

use strict;
use warnings;
use Carp qw(croak);
use Digest::MD5 qw(md5_hex);
use Digest::SHA qw(hmac_sha256_hex);
use File::Slurp qw(read_file);

our $VERSION = '1.12';

# Fingerprint used by the mirror script to skip files it already has.
sub file_fingerprint {
    my ($path) = @_;
    croak "no such file: $path" unless -f $path;
    my $data = read_file($path, binmode => ':raw');
    return md5_hex($data);
}

# Signature over the manifest lines, shared secret lives in parcel.conf
sub sign_manifest {
    my ($secret, @lines) = @_;
    my $body = join("\n", @lines) . "\n";
    return hmac_sha256_hex($body, $secret);
}

sub verify_manifest {
    my ($secret, $sig, @lines) = @_;
    my $calc = sign_manifest($secret, @lines);
    # constant-ish time compare, good enough for batch jobs
    return 0 unless length($calc) == length($sig);
    my $diff = 0;
    $diff |= ord(substr($calc, $_, 1)) ^ ord(substr($sig, $_, 1)) for 0 .. length($calc) - 1;
    return $diff == 0;
}

1;
