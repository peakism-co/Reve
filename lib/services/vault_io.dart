// SPDX-FileCopyrightText: 2026 Peakism
// SPDX-License-Identifier: GPL-3.0-only

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:encrypt/encrypt.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:pointycastle/export.dart'
    show HMac, PBKDF2KeyDerivator, Pbkdf2Parameters, SHA256Digest;

const _storage = FlutterSecureStorage();
const _passphraseKey = 'reve_vault_passphrase';
const _recoveryKey = 'reve_vault_recovery';

/// PBKDF2-HMAC-SHA256 cost. High enough to slow guessing, low enough to stay
/// usable in pure Dart on a phone.
const int _pbkdf2Iterations = 200000;
const int _minIterations = 10000;
const int _maxIterations = 2000000;

const int _magicLength = 4;
const int _versionOffset = 4;
const int _version = 2;
const int _fileNonceOffset = 5;
const int _fileNonceLength = 12;
const int _passSaltOffset = 17;
const int _saltLength = 16;
const int _iterationsOffset = 33;
const int _iterationsLength = 4;
const int _passNonceOffset = 37;
const int _nonceLength = 12;
const int _wrappedKeyLength = 48; // 32-byte key + 16-byte GCM tag
const int _wrappedPassOffset = 49;
const int _recNonceOffset = 97;
const int _wrappedRecOffset = 109;
const int _headerLength = 157;
const int _sharedPrefixLength =
    _iterationsOffset + _iterationsLength; // magic .. iterations
const int _tagLength = 16;

const _magic = <int>[0x52, 0x56, 0x4C, 0x54]; // "RVLT"
const _passLabel = 'reve-vault-v2:pass';
const _recoveryLabel = 'reve-vault-v2:recovery';

Uint8List _randomBytes(int length) {
  final random = Random.secure();
  return Uint8List.fromList(
    List<int>.generate(length, (_) => random.nextInt(256)),
  );
}

Future<bool> hasVaultKey() async =>
    (await _storage.read(key: _passphraseKey)) != null;

Future<void> setVaultPassphrase(String passphrase) async {
  await _storage.write(key: _passphraseKey, value: passphrase.trim());
}

Future<String> vaultRecoveryKey() async {
  final existing = await _storage.read(key: _recoveryKey);
  if (existing != null) return existing;
  final key = _randomBytes(32);
  final hex = key.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  await _storage.write(key: _recoveryKey, value: hex);
  return hex;
}

Uint8List? _hexToBytes(String? value) {
  if (value == null) return null;
  final text = value.trim();
  if (!RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(text)) return null;
  final out = Uint8List(32);
  for (var i = 0; i < 32; i++) {
    out[i] = int.parse(text.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

Uint8List _deriveKey(String passphrase, Uint8List salt, int iterations) {
  final derivator = PBKDF2KeyDerivator(HMac(SHA256Digest(), 64))
    ..init(Pbkdf2Parameters(salt, iterations, 32));
  return derivator.process(Uint8List.fromList(utf8.encode(passphrase)));
}

Uint8List _gcmEncrypt(
    Uint8List key, Uint8List nonce, Uint8List plain, Uint8List aad) {
  final encrypter = Encrypter(AES(Key(key), mode: AESMode.gcm));
  return encrypter
      .encryptBytes(plain, iv: IV(nonce), associatedData: aad)
      .bytes;
}

Uint8List _gcmDecrypt(
    Uint8List key, Uint8List nonce, Uint8List cipher, Uint8List aad) {
  final encrypter = Encrypter(AES(Key(key), mode: AESMode.gcm));
  final out = encrypter.decryptBytes(
    Encrypted(cipher),
    iv: IV(nonce),
    associatedData: aad,
  );
  return Uint8List.fromList(out);
}

void _writeUint32(Uint8List buffer, int offset, int value) {
  buffer[offset] = (value >> 24) & 0xFF;
  buffer[offset + 1] = (value >> 16) & 0xFF;
  buffer[offset + 2] = (value >> 8) & 0xFF;
  buffer[offset + 3] = value & 0xFF;
}

int _readUint32(Uint8List buffer, int offset) =>
    (buffer[offset] << 24) |
    (buffer[offset + 1] << 16) |
    (buffer[offset + 2] << 8) |
    buffer[offset + 3];

Uint8List _withLabel(Uint8List prefix, String label) =>
    Uint8List.fromList([...prefix, ...utf8.encode(label)]);

bool _hasMagic(Uint8List bytes) {
  if (bytes.length < _magicLength) return false;
  for (var i = 0; i < _magicLength; i++) {
    if (bytes[i] != _magic[i]) return false;
  }
  return true;
}

/// Envelope scheme:
///   random 32-byte content key (CK) encrypts the file with AES-256-GCM.
///   CK is wrapped once with a PBKDF2(passphrase) key and once with the
///   32-byte recovery key. Either secret opens the file.
///   The header stores salts, nonces and both wrapped keys. The whole header
///   is authenticated as additional data of the file's GCM tag.
Future<Uint8List> encryptBytes(Uint8List bytes) async {
  final passphrase = await _storage.read(key: _passphraseKey);
  if (passphrase == null) {
    throw Exception('Set a vault passphrase before encrypting files');
  }
  final recoveryHex = await _storage.read(key: _recoveryKey) ?? await vaultRecoveryKey();
  final recoveryKey = _hexToBytes(recoveryHex);
  if (recoveryKey == null) {
    throw Exception('Recovery key is missing or damaged. Rotate it in Vault settings.');
  }

  final contentKey = _randomBytes(32);
  final fileNonce = _randomBytes(_fileNonceLength);
  final passSalt = _randomBytes(_saltLength);
  final passNonce = _randomBytes(_nonceLength);
  final recNonce = _randomBytes(_nonceLength);

  final shared = Uint8List(_sharedPrefixLength);
  shared.setRange(0, _magicLength, _magic);
  shared[_versionOffset] = _version;
  shared.setRange(_fileNonceOffset, _fileNonceOffset + _fileNonceLength, fileNonce);
  shared.setRange(_passSaltOffset, _passSaltOffset + _saltLength, passSalt);
  _writeUint32(shared, _iterationsOffset, _pbkdf2Iterations);

  final passKey = _deriveKey(passphrase, passSalt, _pbkdf2Iterations);
  final wrappedPass = _gcmEncrypt(
    passKey,
    passNonce,
    contentKey,
    _withLabel(shared, _passLabel),
  );
  final wrappedRec = _gcmEncrypt(
    recoveryKey,
    recNonce,
    contentKey,
    _withLabel(shared, _recoveryLabel),
  );
  if (wrappedPass.length != _wrappedKeyLength ||
      wrappedRec.length != _wrappedKeyLength) {
    throw StateError('Unexpected wrapped key length');
  }

  final header = Uint8List(_headerLength)..setRange(0, _sharedPrefixLength, shared);
  header.setRange(_passNonceOffset, _passNonceOffset + _nonceLength, passNonce);
  header.setRange(_wrappedPassOffset,
      _wrappedPassOffset + _wrappedKeyLength, wrappedPass);
  header.setRange(_recNonceOffset, _recNonceOffset + _nonceLength, recNonce);
  header.setRange(
      _wrappedRecOffset, _wrappedRecOffset + _wrappedKeyLength, wrappedRec);

  final cipher = _gcmEncrypt(contentKey, fileNonce, bytes, header);
  final out = Uint8List(_headerLength + cipher.length);
  out.setRange(0, _headerLength, header);
  out.setRange(_headerLength, out.length, cipher);
  return out;
}

Future<Uint8List> decryptBytes(Uint8List bytes) async {
  if (!_hasMagic(bytes) || bytes.length <= _versionOffset) {
    throw Exception(
      'This is not a reve vault file. Files written by the old vault format '
      'cannot be opened because that format was broken.',
    );
  }
  if (bytes[_versionOffset] != _version) {
    throw Exception('Unsupported vault file version');
  }
  if (bytes.length < _headerLength + _tagLength) {
    throw Exception('Vault file is truncated or damaged');
  }
  final passphrase = await _storage.read(key: _passphraseKey);
  if (passphrase == null) {
    throw Exception('Set a vault passphrase to open this file');
  }

  final header = Uint8List.sublistView(bytes, 0, _headerLength);
  final cipher = Uint8List.sublistView(bytes, _headerLength);
  final fileNonce = Uint8List.fromList(
      bytes.sublist(_fileNonceOffset, _fileNonceOffset + _fileNonceLength));
  final passSalt =
      Uint8List.fromList(bytes.sublist(_passSaltOffset, _passSaltOffset + _saltLength));
  final iterations = _readUint32(bytes, _iterationsOffset);
  if (iterations < _minIterations || iterations > _maxIterations) {
    throw Exception('Vault file has an invalid key-derivation cost');
  }
  final passNonce =
      Uint8List.fromList(bytes.sublist(_passNonceOffset, _passNonceOffset + _nonceLength));
  final wrappedPass = Uint8List.fromList(bytes.sublist(
      _wrappedPassOffset, _wrappedPassOffset + _wrappedKeyLength));
  final recNonce =
      Uint8List.fromList(bytes.sublist(_recNonceOffset, _recNonceOffset + _nonceLength));
  final wrappedRec = Uint8List.fromList(
      bytes.sublist(_wrappedRecOffset, _wrappedRecOffset + _wrappedKeyLength));

  final shared = Uint8List.fromList(bytes.sublist(0, _sharedPrefixLength));
  final passAad = _withLabel(shared, _passLabel);
  final recoveryAad = _withLabel(shared, _recoveryLabel);

  Uint8List? contentKey;

  // 1. The passphrase stored on this device.
  try {
    final passKey = _deriveKey(passphrase, passSalt, iterations);
    contentKey = _gcmDecrypt(passKey, passNonce, wrappedPass, passAad);
  } catch (_) {
    contentKey = null;
  }

  // 2. This device's recovery key (also covers a changed passphrase).
  if (contentKey == null) {
    final recoveryKey = _hexToBytes(await _storage.read(key: _recoveryKey));
    if (recoveryKey != null) {
      try {
        contentKey = _gcmDecrypt(recoveryKey, recNonce, wrappedRec, recoveryAad);
      } catch (_) {
        contentKey = null;
      }
    }
  }

  // 3. A recovery key typed in as the passphrase, for a second device.
  if (contentKey == null) {
    final typedRecoveryKey = _hexToBytes(passphrase);
    if (typedRecoveryKey != null) {
      try {
        contentKey = _gcmDecrypt(
            typedRecoveryKey, recNonce, wrappedRec, recoveryAad);
      } catch (_) {
        contentKey = null;
      }
    }
  }

  if (contentKey == null) {
    throw Exception(
      'Could not decrypt this vault file. The passphrase or recovery key does not match.',
    );
  }

  try {
    return _gcmDecrypt(contentKey, fileNonce, cipher, header);
  } catch (_) {
    throw Exception(
      'Vault file failed the integrity check. It was changed or damaged.',
    );
  }
}
