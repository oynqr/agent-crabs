use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::credential::{
    self, CRED_PROTECT_UV_OPTIONAL_WITH_LIST, CRED_PROTECT_UV_REQUIRED, MakeCredential,
    Verification,
};
use super::device::{CtapError, Device, NoObserver};
use super::emulator::Config;
use super::info::{Info, OptionState};
use super::pin::{self, PinProtocol};
use super::select::{
    Hotplug, PlanError, UvPlan, find_credential, touch_race, verification_plan, wait_for_touch,
};
use super::soft::{Behaviour, SoftAuthenticator};

const RP_ID: &str = "agent-crabs";
const SHORT: Duration = Duration::from_millis(200);

type Soft = Device<SoftAuthenticator>;

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn open_with(behaviour: Behaviour, config: Config) -> (Soft, Info) {
    let mut device = Device::open(
        SoftAuthenticator::with_config(behaviour, config),
        deadline(),
    )
    .unwrap();
    let info = Info::parse(&device.transport_mut().emulator.info()).unwrap();
    (device, info)
}

fn touches(device: &mut Soft) -> usize {
    device.transport_mut().emulator.touches
}

fn enroll(device: &mut Soft, cred_protect: u64) -> Vec<u8> {
    let request = MakeCredential {
        rp_id: RP_ID,
        user_name: "user@host",
        exclude: &[],
        cred_protect: Some(cred_protect),
        verification: Verification::Presence,
        hmac_secret_mc: None,
    };
    credential::make_credential(device, &request, deadline(), &mut NoObserver)
        .unwrap()
        .credential_id
}

#[test]
fn touches_use_selection_or_the_dummy_credential() {
    for selection in [true, false] {
        for with_pin in [false, true] {
            let (mut device, info) = open_with(
                Behaviour::Answer,
                Config {
                    selection,
                    ..Config::default()
                },
            );
            assert_eq!(info.authenticator_selection, selection);
            if with_pin {
                pin::set_pin(&mut device, PinProtocol::Two, b"123456", deadline()).unwrap();
            }
            wait_for_touch(&mut device, &info, deadline(), &mut NoObserver).unwrap();
            assert_eq!(touches(&mut device), 1);
        }
    }
    let (mut device, info) = open_with(Behaviour::Answer, Config::default());
    device.transport_mut().emulator.deny = true;
    let error = wait_for_touch(&mut device, &info, deadline(), &mut NoObserver).unwrap_err();
    assert!(matches!(error, CtapError::Status(_)), "{error:?}");
}

#[test]
fn the_first_touched_device_wins_and_the_others_are_cancelled() {
    let mut candidates = vec![
        open_with(Behaviour::WaitForTouch, Config::default()),
        open_with(Behaviour::Answer, Config::default()),
        open_with(Behaviour::WaitForTouch, Config::default()),
    ];
    let cancelled = AtomicBool::new(false);
    let started = Instant::now();
    assert_eq!(
        touch_race(&mut candidates, deadline(), &cancelled).unwrap(),
        1
    );
    assert!(started.elapsed() < Duration::from_secs(3));
    for index in [0, 2] {
        assert!(candidates[index].0.transport_mut().cancel_count > 0);
    }
}

#[test]
fn a_race_can_be_cancelled_and_reports_errors() {
    let mut waiting = vec![
        open_with(Behaviour::WaitForTouch, Config::default()),
        open_with(Behaviour::WaitForTouch, Config::default()),
    ];
    let cancelled = AtomicBool::new(false);
    let started = Instant::now();
    let error = std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(SHORT);
            cancelled.store(true, Ordering::SeqCst);
        });
        touch_race(&mut waiting, deadline(), &cancelled).unwrap_err()
    });
    assert!(matches!(error, CtapError::Cancelled), "{error:?}");
    assert!(started.elapsed() < Duration::from_secs(3));
    let mut busy = vec![
        open_with(Behaviour::Busy, Config::default()),
        open_with(Behaviour::Busy, Config::default()),
    ];
    let error = touch_race(&mut busy, deadline(), &AtomicBool::new(false)).unwrap_err();
    assert!(matches!(error, CtapError::Busy), "{error:?}");
}

#[test]
fn credentials_are_found_without_a_touch() {
    let (mut device, info) = open_with(Behaviour::Answer, Config::default());
    let ids: Vec<Vec<u8>> = (0..6)
        .map(|_| enroll(&mut device, CRED_PROTECT_UV_OPTIONAL_WITH_LIST))
        .collect();
    let protected = enroll(&mut device, CRED_PROTECT_UV_REQUIRED);
    let before = touches(&mut device);
    let unknown: Vec<Vec<u8>> = (0..9).map(|number| vec![number; 33]).collect();
    let mut search: Vec<&[u8]> = unknown.iter().map(Vec::as_slice).collect();
    search.push(&ids[4]);
    let found = find_credential(
        &mut device,
        &info,
        RP_ID,
        &search,
        deadline(),
        &mut NoObserver,
    );
    assert_eq!(found.unwrap(), Some(9));
    let missing: Vec<&[u8]> = unknown.iter().map(Vec::as_slice).collect();
    let found = find_credential(
        &mut device,
        &info,
        RP_ID,
        &missing,
        deadline(),
        &mut NoObserver,
    );
    assert_eq!(found.unwrap(), None);
    let found = find_credential(
        &mut device,
        &info,
        RP_ID,
        &[&protected],
        deadline(),
        &mut NoObserver,
    );
    assert_eq!(found.unwrap(), None);
    let found = find_credential(
        &mut device,
        &info,
        "example.com",
        &[&ids[0]],
        deadline(),
        &mut NoObserver,
    );
    assert_eq!(found.unwrap(), None);
    assert_eq!(touches(&mut device), before);
}

#[test]
fn lists_that_are_too_long_are_split_again() {
    let (mut device, mut info) = open_with(
        Behaviour::Answer,
        Config {
            maximum_credentials_in_list: 2,
            ..Config::default()
        },
    );
    let id = enroll(&mut device, CRED_PROTECT_UV_OPTIONAL_WITH_LIST);
    info.maximum_credential_count = Some(10);
    let unknown: Vec<Vec<u8>> = (0..5).map(|number| vec![number; 33]).collect();
    let mut search: Vec<&[u8]> = unknown.iter().map(Vec::as_slice).collect();
    search.insert(3, &id);
    let found = find_credential(
        &mut device,
        &info,
        RP_ID,
        &search,
        deadline(),
        &mut NoObserver,
    );
    assert_eq!(found.unwrap(), Some(3));
    info.maximum_credential_id_length = Some(8);
    let found = find_credential(
        &mut device,
        &info,
        RP_ID,
        &search,
        deadline(),
        &mut NoObserver,
    );
    assert_eq!(found.unwrap(), None);
}

#[test]
fn the_verification_plan_follows_the_device_options() {
    let (_, base) = open_with(Behaviour::Answer, Config::default());
    assert_eq!(verification_plan(&base, false), Ok(UvPlan::Presence));
    assert_eq!(
        verification_plan(&base, true),
        Err(PlanError::NoUserVerification)
    );
    let mut with_pin = base.clone();
    with_pin.client_pin = OptionState::Enabled;
    assert_eq!(
        verification_plan(&with_pin, true),
        Ok(UvPlan::Pin(PinProtocol::Two))
    );
    with_pin.pin_protocols = vec![7];
    assert_eq!(
        verification_plan(&with_pin, true),
        Err(PlanError::NoPinProtocol)
    );
    let mut built_in = base.clone();
    built_in.user_verification = OptionState::Enabled;
    assert_eq!(verification_plan(&built_in, true), Ok(UvPlan::BuiltIn));
    let mut always = base;
    always.always_uv = OptionState::Enabled;
    assert_eq!(
        verification_plan(&always, false),
        Err(PlanError::AlwaysUvEnabled)
    );
}

#[test]
fn hotplug_reports_new_hidraw_nodes() {
    let directory =
        std::env::temp_dir().join(format!("agent-crabs-hotplug-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let hotplug = Hotplug::new(&directory).unwrap();
    assert!(!hotplug.wait(Instant::now() + SHORT).unwrap());
    std::fs::write(directory.join("other"), b"").unwrap();
    assert!(!hotplug.wait(Instant::now() + SHORT).unwrap());
    let started = Instant::now();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(SHORT);
            std::fs::write(directory.join("hidraw7"), b"").unwrap();
        });
        assert!(hotplug.wait(deadline()).unwrap());
    });
    assert!(started.elapsed() < Duration::from_secs(3));
    std::fs::remove_dir_all(&directory).unwrap();
}
