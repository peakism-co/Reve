// SPDX-FileCopyrightText: 2026 Peakism
// SPDX-License-Identifier: GPL-3.0-only

import 'package:hive/hive.dart';

const _boxName = 'reve_token_box';

Future<Box<dynamic>> _box() async =>
    Hive.isBoxOpen(_boxName) ? Hive.box(_boxName) : Hive.openBox(_boxName);

Future<String?> readToken(String accountId) async {
  final box = await _box();
  return box.get(accountId) as String?;
}

Future<void> writeToken(String accountId, String token) async {
  final box = await _box();
  await box.put(accountId, token);
}

Future<void> deleteToken(String accountId) async {
  final box = await _box();
  await box.delete(accountId);
}
