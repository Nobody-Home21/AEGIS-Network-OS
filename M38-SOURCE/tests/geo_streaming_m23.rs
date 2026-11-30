//! M23: whole-file-sized imports must use an actual bounded stream, not
//! a Vec containing the upload. Run under Rust and repeat in an appliance guest.
use aegis::{geo::*, storage};
use std::io::{Read, Seek, SeekFrom};

const CSV: &[u8] = b"\xef\xbb\xbf\"0\",\"99\",\"-\",\"-\"\r\n\"100\",\"199\",\"US\",\"United States\"\n\"200\",\"299\",\"CA\",\"Canada\"\r";

struct SmallReads<R>(R);
impl<R: Read> Read for SmallReads<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        { let count = buf.len().min(3); self.0.read(&mut buf[..count]) }
    }
}

#[test]
fn arbitrary_chunk_boundaries_preserve_sha_rows_and_address_family() {
    let baseline = parse_csv(CSV, Some(GeoFamily::Ipv4)).unwrap();
    let incremental = parse_csv_reader(SmallReads(std::io::Cursor::new(CSV)), Some(GeoFamily::Ipv4)).unwrap();
    assert_eq!(incremental.summary, baseline.summary);
    assert_eq!(incremental.ranges, baseline.ranges);
    assert_eq!(incremental.summary.bytes, CSV.len());
    assert_eq!(incremental.summary.sha256, storage::digest(CSV));
}

#[test]
fn imported_stream_reloads_and_does_not_auto_enable_geo_enforcement() {
    let temp = tempfile::tempdir().unwrap();
    let mut reader = SmallSeekReads(std::io::Cursor::new(CSV));
    let published = import_csv_reader(temp.path(), &mut reader, Some(GeoFamily::Ipv4)).unwrap();
    let loaded = load_database(temp.path(), &published.sha256).unwrap();
    assert_eq!(loaded.summary, published);
    assert!(loaded.ranges.len() == 3);
    // The helper creates only data files. Nothing activates a Geo policy.
    assert!(!temp.path().join("state.json").exists());
}

struct SmallSeekReads<R>(R);
impl<R: Read> Read for SmallSeekReads<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        { let count = buf.len().min(2); self.0.read(&mut buf[..count]) }
    }
}
impl<R: Seek> Seek for SmallSeekReads<R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> { self.0.seek(pos) }
}

struct ChangingSource {
    first: Vec<u8>,
    second: Vec<u8>,
    reading: std::io::Cursor<Vec<u8>>,
    rewinds: usize,
}
impl ChangingSource {
    fn new() -> Self {
        let first = CSV.to_vec();
        let mut second = first.clone();
        // Preserve length but change content after validation.
        let index = second.windows(2).position(|window| window == b"US").unwrap();
        second[index] = b'G';
        second[index + 1] = b'B';
        Self { reading: std::io::Cursor::new(first.clone()), first, second, rewinds: 0 }
    }
}
impl Seek for ChangingSource {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        if matches!(pos, SeekFrom::Start(0)) {
            self.rewinds += 1;
            self.reading = std::io::Cursor::new(if self.rewinds < 2 { self.first.clone() } else { self.second.clone() });
        }
        self.reading.seek(pos)
    }
}
impl Read for ChangingSource {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> { self.reading.read(buf) }
}

#[test]
fn changing_source_between_validation_and_copy_is_never_published() {
    let temp = tempfile::tempdir().unwrap();
    let original_digest = storage::digest(CSV);
    let err = import_csv_reader(temp.path(), &mut ChangingSource::new(), Some(GeoFamily::Ipv4)).unwrap_err();
    assert!(err.to_string().contains("source changed"));
    assert!(!temp.path().join("geo/databases").join(format!("{original_digest}.json")).exists());
    assert!(!temp.path().join("geo/databases").join(format!("{original_digest}.csv")).exists());
}

#[test]
fn one_huge_line_is_rejected_without_unbounded_allocation() {
    let row = vec![b'x'; 140_000];
    assert!(parse_csv_reader(std::io::Cursor::new(row), None).is_err());
}

#[test]
fn overlap_header_error_and_extra_columns_are_not_normalized_into_valid_geo() {
    assert!(parse_csv_reader(std::io::Cursor::new(b"ip_from,ip_to,wrong,country_name\n1,2,US,USA\n"),None).is_err());
    assert!(parse_csv_reader(std::io::Cursor::new(b"1,100,US,United States\n99,101,GB,United Kingdom\n"),None).is_err());
    assert!(parse_csv_reader(std::io::Cursor::new(b"1,2,US,United States\n1,2,US,United States,extra\n"),None).is_err());
}

#[test]
fn supported_upload_bound_is_one_binary_gib_and_compiler_range_limit_remains() {
    assert_eq!(MAX_UPLOAD_BYTES, 1024 * 1024 * 1024);
    assert_eq!(MAX_RANGES, 10_000_000);
    assert_eq!(MAX_COMPILED_BYTES, 1024 * 1024 * 1024);
}

#[test]
#[ignore = "full capacity test is run explicitly by the M26 release builder"]
fn geo_ten_million_data_rows() {
    use std::io::{BufWriter, Write};
    let mut file = tempfile::tempfile().unwrap();
    let mut writer = BufWriter::new(&mut file);
    for n in 0..MAX_RANGES {
        writeln!(writer, "{n},{n},US,USA").unwrap();
    }
    writer.flush().unwrap();
    drop(writer);
    let accepted_bytes = file.stream_position().unwrap();
    writeln!(&mut file, "{0},{0},US,USA", MAX_RANGES).unwrap();
    file.rewind().unwrap();
    {
        let parsed = parse_csv_reader((&mut file).take(accepted_bytes), Some(GeoFamily::Ipv4)).unwrap();
        assert_eq!(parsed.summary.row_count, 10_000_000);
        assert_eq!(parsed.summary.countries[0].range_count, MAX_RANGES);
        let config = GeoConfig {
            enabled: true, database_sha256: Some(parsed.summary.sha256.clone()), blocked_countries: vec!["US".into()],
            unknown_action: UnknownAction::Block, scopes: vec![GeoScope {
                id: "wan-in".into(), enabled: true, chain: GeoChain::Forward,
                direction: GeoDirection::Inbound, interfaces: vec!["wan0".into()],
            }], ..Default::default()
        };
        let rules = compile_nft(&config, Some(&parsed), &["wan0".into()]).unwrap();
        let last = std::net::Ipv4Addr::from((MAX_RANGES-1) as u32);
        assert_eq!(rules.matches(&format!("0.0.0.0-{last}")[..]).count(),2);
        assert!(std::sync::Arc::ptr_eq(&parsed.ranges[0].country, &parsed.ranges[MAX_RANGES-1].country));
    }
    file.rewind().unwrap();
    let error = parse_csv_reader(file, Some(GeoFamily::Ipv4)).unwrap_err();
    assert!(error.to_string().contains("range count limit"));
}
