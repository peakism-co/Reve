// SPDX-FileCopyrightText: 2026 Peakism
// SPDX-License-Identifier: GPL-3.0-only

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

const _storage = FlutterSecureStorage();

String _keyFor(String accountId) => 'reve_token_$accountId';

Future<String?> readToken(String accountId) =>
    _storage.read(key: _keyFor(accountId));

Future<void> writeToken(String accountId, String token) =>
    _storage.write(key: _keyFor(accountId), value: token);

Future<void> deleteToken(String accountId) =>
    _storage.delete(key: _keyFor(accountId));
