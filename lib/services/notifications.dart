// SPDX-FileCopyrightText: 2026 Peakism
// SPDX-License-Identifier: GPL-3.0-only

/// Transfer notifications. The browser has no notification channel here.
library;

export 'notifications_stub.dart' if (dart.library.io) 'notifications_io.dart';
