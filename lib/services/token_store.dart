// SPDX-FileCopyrightText: 2026 Peakism
// SPDX-License-Identifier: GPL-3.0-only

/// Stores GitHub tokens away from the plain Hive box.
///
/// Native builds use the platform keystore (Android Keystore / iOS Keychain)
/// through flutter_secure_storage. Web builds keep the existing local Hive
/// store, because a browser has no keystore; the web client's token risk is
/// handled by the strict Content-Security-Policy of index.html.
export 'token_store_stub.dart' if (dart.library.io) 'token_store_io.dart';
