use anyhow::Result;
use omafaze_disk::{
    boot::{measurements::PcrMeasurements, nv_identity::NvIdentity},
    tpm::{
        mock::MockTpm,
        reader::{PcrObservation, TpmReader, TpmSnapshot},
    },
};

const INDEX: u32 = 0x0197b6f9;

fn fixture() -> TpmSnapshot {
    let mut nv_policy = [0u8; 34];

    hex::decode_to_slice(
        "000b577ebd1fcde68ac1ab7c943f44a966c72ec34d6bbb6ddbf447725e482ad05ac5",
        &mut nv_policy,
    )
    .unwrap();

    TpmSnapshot {
        measurements: PcrMeasurements {
            pcr4: "85e801fc663037250c74ff0b00fc97a2f2d63a9e7951d2fbe54b81a1bcc03db1".into(),
            pcr7: "e258c10381039e0ce1b8534109bcf199faf616b1abfb46883371c71bd29ac231".into(),
            pcr9: "e021b86df3ec014e895ecca6bb43577a519d695493e71562262f202bcd444d9b".into(),
            pcr12: "7ae86c0000cdf54631269a7b1fbf20f53053ebf12f470faada3a646bf42bd597".into(),
        },
        identity: NvIdentity {
            index: INDEX,
            name: "000bc253a50ef30013d3a2f8f1872cfc642b430b8af9a26575565bacd9f815bb7424".into(),
            name_algorithm: 0x000b,
            attributes: 0x20021008,
            data_size: 34,
            authorization_policy:
                "a53bcdde5a83a6124051c9e50dc99005cd33f2ad8014056832581f3a2cf958d1".into(),
        },
        nv_policy,
    }
}

#[test]
fn stable_snapshot_verified() {
    let expected = fixture();
    let mut tpm = MockTpm::new(expected.clone()).unwrap();

    assert_eq!(tpm.read_snapshot(INDEX).unwrap(), expected);
}

#[test]
fn incorrect_index_rejected() {
    let mut tpm = MockTpm::new(fixture()).unwrap();
    assert!(tpm.read_snapshot(INDEX + 1).is_err());
}

#[test]
fn malformed_nv_rejected() {
    let mut snapshot = fixture();
    snapshot.nv_policy[1] = 0xff;
    assert!(MockTpm::new(snapshot).is_err());
}

#[test]
fn malformed_pcr_rejected() {
    let mut snapshot = fixture();
    snapshot.measurements.pcr9 = "invalid".into();
    assert!(MockTpm::new(snapshot).is_err());
}

#[test]
fn modified_identity_rejected() {
    let mut snapshot = fixture();
    snapshot.identity.attributes ^= 1;
    assert!(MockTpm::new(snapshot).is_err());
}

struct ChangingTpm {
    snapshot: TpmSnapshot,
    reads: usize,
}

impl TpmReader for ChangingTpm {
    fn read_pcrs(&mut self) -> Result<PcrObservation> {
        Ok(PcrObservation {
            measurements: self.snapshot.measurements.clone(),
            update_counter: 0,
        })
    }

    fn read_nv_identity(&mut self, _: u32) -> Result<NvIdentity> {
        Ok(self.snapshot.identity.clone())
    }

    fn read_nv_policy(&mut self, _: u32) -> Result<[u8; 34]> {
        self.reads += 1;
        let mut policy = self.snapshot.nv_policy;

        if self.reads > 1 {
            policy[33] ^= 1;
        }

        Ok(policy)
    }
}

#[test]
fn concurrent_nv_change_rejected() {
    let mut tpm = ChangingTpm {
        snapshot: fixture(),
        reads: 0,
    };

    assert!(tpm.read_snapshot(INDEX).is_err());
}

#[derive(Clone, Copy)]
enum Change {
    Counter,
    Measurements,
    Identity,
    None,
}

struct UnstableTpm {
    snapshot: TpmSnapshot,
    change: Change,
    pcr_reads: usize,
    identity_reads: usize,
}

impl TpmReader for UnstableTpm {
    fn read_pcrs(&mut self) -> Result<PcrObservation> {
        self.pcr_reads += 1;

        let mut measurements = self.snapshot.measurements.clone();

        let mut counter = 100;

        if self.pcr_reads > 1 {
            match self.change {
                Change::Counter => counter += 1,
                Change::Measurements => {
                    measurements.pcr9 = "00".repeat(32);
                }
                _ => {}
            }
        }

        Ok(PcrObservation {
            measurements,
            update_counter: counter,
        })
    }

    fn read_nv_identity(&mut self, _: u32) -> Result<NvIdentity> {
        self.identity_reads += 1;

        let mut identity = self.snapshot.identity.clone();

        if self.identity_reads > 1 && matches!(self.change, Change::Identity) {
            identity.attributes ^= 1;
        }

        Ok(identity)
    }

    fn read_nv_policy(&mut self, _: u32) -> Result<[u8; 34]> {
        Ok(self.snapshot.nv_policy)
    }
}

fn unstable(change: Change) -> UnstableTpm {
    UnstableTpm {
        snapshot: fixture(),
        change,
        pcr_reads: 0,
        identity_reads: 0,
    }
}

#[test]
fn changed_counter_rejected() {
    let mut tpm = unstable(Change::Counter);

    let error = tpm.read_snapshot(INDEX).unwrap_err();

    assert!(error.to_string().contains("update counter"));
}

#[test]
fn changed_measurements_rejected() {
    let mut tpm = unstable(Change::Measurements);

    let error = tpm.read_snapshot(INDEX).unwrap_err();

    assert!(error.to_string().contains("measurements changed"));
}

#[test]
fn changed_identity_rejected() {
    let mut tpm = unstable(Change::Identity);

    assert!(tpm.read_snapshot(INDEX).is_err());
}

#[test]
fn stable_nonzero_counter_accepted() {
    let mut tpm = unstable(Change::None);

    assert_eq!(tpm.read_snapshot(INDEX).unwrap(), fixture());
}
