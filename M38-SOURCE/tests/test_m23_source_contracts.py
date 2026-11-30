"""Source-shape regressions for M23; not a replacement for Rust or QEMU."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]

def body(name):
    return (ROOT/name).read_text()

class GeoImportContracts(unittest.TestCase):
    def test_one_gib_constant(self):
        self.assertIn('MAX_UPLOAD_BYTES: usize = 1024 * 1024 * 1024', body('src/geo.rs'))
        self.assertIn('MAX_RANGES: usize = 10_000_000', body('src/geo.rs'))
        self.assertIn('MAX_COMPILED_BYTES: usize = 1024 * 1024 * 1024', body('src/geo.rs'))

    def test_no_whole_file_read_in_cli_and_server(self):
        main=body('src/main.rs')
        server=body('src/server.rs')
        self.assertNotIn('read_bounded(&file, aegis::geo::MAX_UPLOAD_BYTES', main)
        handler=server.split('async fn geo_import(')[1].split('async fn geo_delete(')[0]
        self.assertIn('with_completed_upload', handler)
        self.assertIn('parse_csv_reader', handler)
        self.assertIn('publish_validated_csv', handler)
        self.assertNotIn('read_upload(', handler)

    def test_existing_authenticated_upload_lock_kept_during_import(self):
        source=body('src/updates.rs')
        method=source.split('pub fn with_completed_upload')[1].split('pub fn read_upload')[0]
        self.assertIn('let _lock = self.lock()?', method)
        self.assertIn('open_file(&path, false, false)?', method)
        self.assertIn('file.metadata()?.len() != upload.expected_bytes', method)

    def test_parser_streaming_bounds(self):
        source=body('src/geo.rs')
        for assertion in ['records_stream_with_limit(', 'BufReader::with_capacity', 'source.take(',
                          'MAX_CSV_RECORD_BYTES', 'field.len() <= 4096', 'record.len() <= 32',
                          'ranges.len() < MAX_RANGES', 'ranges.sort_unstable_by_key',
                          'sha.update(chunk)', 'sha.finalize()']:
            self.assertIn(assertion, source)
        self.assertIn('Geo source changed between validation and durable publication', source)
        staged = source.split('// Stage in the same directory.')[1].split('pub fn import_csv(')[0]
        self.assertLess(staged.index('output.sync_all()?'),staged.index('fs::rename(&temporary, &path)?'))
        self.assertLess(staged.index('fs::rename(&temporary, &path)?'),staged.index('storage::atomic_json(&metadata, &summary)?'))

    def test_status_does_not_rehash_one_gib_on_every_poll(self):
        source=body('src/extensions.rs')
        read=source.split('pub fn geo_status(')[1].split('pub fn status(')[0]
        self.assertIn('status_bundle_metadata(', read)
        self.assertNotIn('load_bundle(', read)
        self.assertNotIn('compile_policy_or_recover(', read)
        self.assertIn('catalog_metadata_only_not_content_integrity', read)
        self.assertIn('file identity only',body('web/security-ui.js'))

    def test_web_limit_matches_backend(self):
        web=body('web/security-ui.js')
        self.assertIn('file.size>1073741824', web)
        self.assertIn('Maximum 1 GiB per file', web)
        self.assertNotIn('Maximum 128 MiB per file',web)
        self.assertIn('file.slice(offset,end).arrayBuffer()', body('web/app.js'))

    def test_old_geo_policy_limits_are_never_removed(self):
        source=body('src/geo.rs')
        self.assertIn('overlapping or duplicate Geo ranges are not permitted',source)
        self.assertIn('summary.row_count <= MAX_RANGES', source)
        self.assertIn('summary.bytes <= MAX_UPLOAD_BYTES',source)
        self.assertIn('geo::',body('src/extensions.rs'))

class BackupMigrationContracts(unittest.TestCase):
    def test_large_geo_backup_uses_the_upload_bound_and_has_a_separate_transfer_budget(self):
        source=body('src/extensions.rs')
        self.assertIn('utm::read_regular(&dir.join(csv), geo::MAX_UPLOAD_BYTES as u64)',source)
        self.assertIn('2 * crate::geo::MAX_UPLOAD_BYTES as u64',body('src/backup.rs'))
        self.assertIn('"maximum_backup_bytes":crate::backup::MAX_BACKUP_BYTES',body('src/updates.rs'))

    def test_authenticated_source_schema_in_inspection(self):
        source=body('src/backup.rs')
        self.assertIn('pub source_state_schema: u32',source)
        self.assertIn('source_state_schema: a.state_schema',source)
        self.assertIn('[1, 2, 3, updates::Release::current().state_schema]',source)
        self.assertIn('m23_authenticated_generations_one_two_three_normalize_to_four_on_fresh_state',source)
        self.assertIn('m23_future_generation_cannot_enter_an_existing_restoration',source)
        self.assertIn('Source state generation',body('web/app.js'))

    def test_old_disk_not_mounted_for_in_place_conversion(self):
        installer=body('appliance/validation/install.sh')
        self.assertIn('live_incompatible_installation',installer)
        self.assertIn('state_reuse_allowed',body('src/appliance_status.rs'))
        self.assertIn('in_place_upgrade_allowed',body('src/appliance_status.rs'))
        self.assertIn('old_disk_must_remain_detached_and_unmodified',body('src/appliance_status.rs'))
        self.assertIn('self.release.state_schema != installed.state_schema',body('src/updates.rs'))

    def test_no_false_native_pass(self):
        s=body('scripts/qualify-m23-native.py')
        self.assertIn('"qualified": False',s.replace("'qualified': False",'"qualified": False'))
        self.assertIn("'legacy_backup_restoration_qualified': False",s)
        self.assertIn("'status'] = 'PARTIAL'",s)
        self.assertIn("'status'] = 'FAILED'",s)
        self.assertIn('installer-boot-check.py',s)

if __name__=='__main__': unittest.main()
