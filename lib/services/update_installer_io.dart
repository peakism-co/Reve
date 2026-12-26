// SPDX-FileCopyrightText: 2026 Peakism
// SPDX-License-Identifier: GPL-3.0-only

import 'dart:io';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;
import 'package:open_filex/open_filex.dart';

import 'updater.dart';

class _DigestSink implements Sink<crypto.Digest> {
  crypto.Digest? value;

  @override
  void add(crypto.Digest data) => value = data;

  @override
  void close() {}
}

/// Streams the APK into the app's temp directory. Split APKs are ~20 MB, so
/// this never needs to hold the whole file in memory. The SHA-256 is computed
/// while streaming and the file is deleted on any mismatch.
Future<String> downloadApk(
  UpdateAsset asset, {
  required String expectedSha256,
  void Function(double? fraction, int loaded)? onProgress,
}) async {
  if (!Updater.isReleaseUrl(asset.url)) {
    throw Exception('Refusing to download an update from an unexpected address.');
  }
  final expected = expectedSha256.trim().toLowerCase();
  if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(expected)) {
    throw Exception('The published checksum for this update is not valid.');
  }
  final fileName = asset.name.split(RegExp(r'[/\\]')).last;
  if (fileName.isEmpty || fileName.contains('..')) {
    throw Exception('Refusing an update with an unsafe file name.');
  }

  final path = '${Directory.systemTemp.path}/$fileName';
  final file = File(path);
  final sink = file.openWrite();
  final digestSink = _DigestSink();
  final digestInput = crypto.sha256.startChunkedConversion(digestSink);
  final client = http.Client();
  var ok = false;
  try {
    final response = await client
        .send(http.Request('GET', Uri.parse(asset.url)))
        .timeout(const Duration(minutes: 10));
    if (response.statusCode != 200) {
      await response.stream.drain<void>();
      throw Exception('Download failed (HTTP ${response.statusCode}).');
    }
    final reported = response.contentLength;
    final total = reported != null && reported > 0 ? reported : asset.size;
    var received = 0;
    await for (final chunk in response.stream.timeout(const Duration(minutes: 5))) {
      sink.add(chunk);
      digestInput.add(chunk);
      received += chunk.length;
      onProgress?.call(total > 0 ? received / total : null, received);
    }
    await sink.close();
    digestInput.close();
    client.close();

    final saved = await file.length();
    if (asset.size > 0 && saved != asset.size) {
      throw Exception('Download incomplete: $saved of ${asset.size} bytes. Try again.');
    }
    final actual = digestSink.value?.toString() ?? '';
    if (actual != expected) {
      throw Exception(
          'The downloaded APK does not match the published checksum. Install cancelled.');
    }
    ok = true;
    return path;
  } finally {
    try {
      await sink.close();
    } catch (_) {
      // Already closed on the success path; ignore here.
    }
    client.close();
    if (!ok) {
      try {
        if (await file.exists()) await file.delete();
      } catch (_) {
        // Best effort cleanup.
      }
    }
  }
}

/// Hands the APK to Android's package installer. `open_filex` supplies the
/// FileProvider URI that modern Android requires. Android still verifies that
/// the APK is signed by the same key as the installed app.
Future<void> installApk(String path) async {
  final result = await OpenFilex.open(
    path,
    type: 'application/vnd.android.package-archive',
  );
  if (result.type != ResultType.done) {
    final why = result.message.isEmpty ? 'the installer refused the file' : result.message;
    throw Exception('Installer returned ${result.type.name}: $why. '
        'Allow this app to install unknown apps in Android settings, then try again.');
  }
}
