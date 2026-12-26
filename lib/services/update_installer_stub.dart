// SPDX-FileCopyrightText: 2026 Peakism
// SPDX-License-Identifier: GPL-3.0-only

import 'updater.dart';

Future<String> downloadApk(
  UpdateAsset asset, {
  required String expectedSha256,
  void Function(double? fraction, int loaded)? onProgress,
}) async {
  throw UnsupportedError('Updates can only be installed from the app.');
}

Future<void> installApk(String path) async {
  throw UnsupportedError('Updates can only be installed from the app.');
}
