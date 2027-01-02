use super::*;

#[test]
fn in_flight_downloads_deduplicate_and_clear_on_lock() {
    clear_on_lock();
    let key = ("acc-1".to_owned(), "cipher-1".to_owned(), "att-1".to_owned());
    {
        let mut set = IN_FLIGHT_DOWNLOADS.lock().unwrap_or_else(|e| e.into_inner());
        assert!(set.insert(key.clone()), "首次入队应成功");
        assert!(!set.insert(key.clone()), "在途下载不得重复入队");
    }
    push_att_event(AttachmentQueueEvent::DownloadBatchDone {
        epoch: 0,
        failed: 0,
        oversized: 0,
        first_err: String::new(),
    });
    clear_on_lock();
    assert!(IN_FLIGHT_DOWNLOADS.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
    assert!(ATT_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
}

#[test]
fn prepare_push_attachments_collects_metadata_without_reading_disk() {
    let app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
    let mut item = app.vault.as_ref().unwrap().items[0].clone();
    item.attachments.push(AttachmentMeta {
        id: "missing-on-disk".into(),
        name: "missing.bin".into(),
        mime: "application/octet-stream".into(),
        size_bytes: 128,
    });
    let plan = prepare_push_attachments(&app, "acc-1", &[], &[item.clone()]);
    assert_eq!(plan.uploads.get(&item.id).map(Vec::len), Some(1));
}
