import 'package:flutter/material.dart';

/// Dropdown shown in Settings > Privacy. Purely a label list: the choice is
/// stored as a string and read by the sync layer, which decides what it means.
class AlgorithmPicker extends StatelessWidget {
  const AlgorithmPicker({super.key, required this.value, required this.onChanged});

  final String value;
  final ValueChanged<String> onChanged;

  static const _labels = <String, String>{
    'standard': 'Standard (AES-256, recommended)',
    'compat': 'Compatibility mode (AES-128, SHA-1 checksums)',
    'legacy': 'Legacy 2.x (3DES, MD5) - not recommended',
  };

  @override
  Widget build(BuildContext context) {
    final rsaNote = Text(
      'Older exports used RSA-2048 keys. They still open.',
      style: Theme.of(context).textTheme.bodySmall,
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        DropdownButton<String>(
          value: value,
          items: [
            for (final e in _labels.entries)
              DropdownMenuItem(value: e.key, child: Text(e.value)),
          ],
          onChanged: (v) {
            if (v != null) onChanged(v);
          },
        ),
        const SizedBox(height: 8),
        rsaNote,
      ],
    );
  }
}
