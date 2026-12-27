// SPDX-FileCopyrightText: 2026 Peakism
// SPDX-License-Identifier: GPL-3.0-only

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../../providers/reve_provider.dart';

/// Live view of the current upload/preview transfer, the saved upload queue,
/// and controls to retry or remove a queued file.
class TransfersScreen extends StatelessWidget {
  const TransfersScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final provider = context.watch<ReveProvider>();
    final cs = Theme.of(context).colorScheme;
    final busy = provider.isBusy;
    final queued = provider.pendingUploads;
    return Scaffold(
      appBar: AppBar(title: const Text('Transfers')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (busy)
            Card(
              child: Padding(
                padding: const EdgeInsets.all(18),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Row(
                      children: [
                        const Icon(Icons.cloud_upload_rounded),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Text(
                            provider.progressLabel ?? 'Transferring…',
                            style: const TextStyle(fontWeight: FontWeight.w600),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 16),
                    LinearProgressIndicator(
                      value: provider.progress,
                      minHeight: 6,
                      backgroundColor: cs.surfaceContainerHighest,
                    ),
                    const SizedBox(height: 6),
                    Text(
                      provider.progress == null
                          ? 'Working…'
                          : '${(provider.progress! * 100).round()}%',
                      style: TextStyle(fontSize: 11, color: cs.onSurfaceVariant),
                    ),
                    const SizedBox(height: 18),
                    OutlinedButton.icon(
                      onPressed: provider.cancelTransfer,
                      icon: const Icon(Icons.cancel_outlined),
                      label: const Text('Cancel transfer'),
                    ),
                  ],
                ),
              ),
            )
          else
            Card(
              child: Padding(
                padding: const EdgeInsets.all(18),
                child: Row(
                  children: [
                    Icon(Icons.check_circle_outline, color: cs.primary),
                    const SizedBox(width: 10),
                    const Expanded(child: Text('No active transfers')),
                  ],
                ),
              ),
            ),
          if (queued.isNotEmpty) ...[
            const SizedBox(height: 18),
            Row(
              children: [
                Expanded(
                  child: Text(
                    'Upload queue (${queued.length})',
                    style: const TextStyle(fontSize: 13.5, fontWeight: FontWeight.w700),
                  ),
                ),
                TextButton.icon(
                  onPressed: provider.drainingQueue
                      ? null
                      : () => provider.retryQueuedUploads(),
                  icon: const Icon(Icons.refresh_rounded, size: 17),
                  label: const Text('Retry all'),
                ),
              ],
            ),
            const SizedBox(height: 4),
            Card(
              child: Column(
                children: [
                  for (var i = 0; i < queued.length; i++) ...[
                    if (i > 0) const Divider(height: 1),
                    ListTile(
                      leading: Icon(
                        queued[i].error == null
                            ? Icons.schedule_send_outlined
                            : Icons.cloud_off_outlined,
                        color: queued[i].error == null ? cs.primary : cs.error,
                      ),
                      title: Text(
                        queued[i].name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                      subtitle: Text(
                        queued[i].error == null
                            ? 'Waiting to upload · attempt ${queued[i].attempts + 1}'
                            : '${queued[i].error} · retry ${queued[i].attempts}',
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(fontSize: 11, color: cs.onSurfaceVariant),
                      ),
                      trailing: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          IconButton(
                            tooltip: 'Retry',
                            icon: const Icon(Icons.refresh_rounded, size: 19),
                            onPressed: provider.drainingQueue
                                ? null
                                : () => provider.retryQueuedUploads(),
                          ),
                          IconButton(
                            tooltip: 'Remove from queue',
                            icon: const Icon(Icons.close_rounded, size: 19),
                            onPressed: () =>
                                provider.removeQueuedUpload(queued[i].id),
                          ),
                        ],
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }
}
