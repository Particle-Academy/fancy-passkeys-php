<?php

declare(strict_types=1);

use Composer\InstalledVersions;

// A login reaches the CBOR decoder before the visitor is known, so a version with a
// known fault there must not be installable next to this package.
it('refuses the cbor-php versions that harmful data can exhaust', function (string $version, bool $refused) {
    $rule = json_decode((string) file_get_contents(__DIR__.'/../composer.json'), true)['conflict']['spomky-labs/cbor-php'] ?? '';

    $hit = false;
    foreach (array_filter(explode(' || ', $rule)) as $range) {
        $all = true;
        foreach (explode(' ', $range) as $part) {
            preg_match('/^(>=|<)(.+)$/', $part, $m);
            $all = $all && version_compare($version, $m[2], $m[1]);
        }
        $hit = $hit || $all;
    }

    expect($hit)->toBe($refused);
})->with([
    ['3.4.0', true], ['3.4.2', true], ['3.4.4', true], ['3.4.5', false], ['3.4.9', false],
    ['3.5.0', true], ['3.5.1', true], ['3.5.2', false], ['3.6.0', false],
]);

it('is tested with a version it accepts', function () {
    $v = (string) InstalledVersions::getVersion('spomky-labs/cbor-php');
    $fixed = version_compare($v, '3.5.0.0', '<') ? '3.4.5.0' : '3.5.2.0';

    expect(version_compare($v, $fixed, '>='))->toBeTrue("cbor-php {$v} is installed");
});
