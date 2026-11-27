use super::*;

#[tokio::test]
async fn packet_up_reassembles_out_of_order_and_skips_duplicates() {
    let queue = UploadQueue::new(10);

    queue.push_packet(2, Bytes::from_static(b"world")).await.unwrap();
    queue.push_packet(0, Bytes::from_static(b"hello ")).await.unwrap();
    queue.push_packet(1, Bytes::new()).await.unwrap(); // empty packet advances seq
    queue.push_packet(0, Bytes::from_static(b"dup")).await.unwrap();

    assert_eq!(
        queue.next_chunk().await.unwrap().as_deref(),
        Some(&b"hello "[..])
    );
    assert_eq!(
        queue.next_chunk().await.unwrap().as_deref(),
        Some(&b"world"[..])
    );

    // Late duplicate after next_seq moved past 2 is ignored
    queue.push_packet(2, Bytes::from_static(b"late")).await.unwrap();
    queue.close();
    assert_eq!(queue.next_chunk().await.unwrap(), None);
}

#[tokio::test]
async fn packet_up_overflow_errors_reader_and_writers() {
    let queue = UploadQueue::new(2);
    // Missing seq=0, push 3 future packets > max_packets(2)
    queue.push_packet(1, Bytes::from_static(b"a")).await.unwrap();
    queue.push_packet(2, Bytes::from_static(b"b")).await.unwrap();
    queue.push_packet(3, Bytes::from_static(b"c")).await.unwrap();

    let err = queue.next_chunk().await.unwrap_err();
    assert!(err.to_string().contains("too large"));
    assert!(matches!(
        queue.push_packet(4, Bytes::from_static(b"d")).await,
        Err(Error::PacketQueueOverflow)
    ));
}

#[tokio::test]
async fn stream_up_streams_chunks_and_rejects_second_attach() {
    let queue = UploadQueue::new(8);
    let writer = queue.attach_stream().unwrap();

    // Second stream attach and packet push both fail with StreamConflict
    assert!(matches!(queue.attach_stream(), Err(Error::StreamConflict)));
    assert!(matches!(
        queue.push_packet(0, Bytes::from_static(b"x")).await,
        Err(Error::StreamConflict)
    ));

    writer.push(Ok(Bytes::from_static(b"chunk-1"))).await.unwrap();
    writer.push(Ok(Bytes::from_static(b"chunk-2"))).await.unwrap();
    drop(writer);

    assert_eq!(
        queue.next_chunk().await.unwrap().as_deref(),
        Some(&b"chunk-1"[..])
    );
    assert_eq!(
        queue.next_chunk().await.unwrap().as_deref(),
        Some(&b"chunk-2"[..])
    );
    assert_eq!(queue.next_chunk().await.unwrap(), None);
}

#[tokio::test]
async fn close_wakes_wait_closed_and_unblocks_reader() {
    let queue = UploadQueue::new(4);
    let writer = queue.attach_stream().unwrap();

    let queue_clone = queue.clone();
    let closer = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        queue_clone.close();
    });

    writer.wait_closed().await;
    closer.await.unwrap();
    assert_eq!(queue.next_chunk().await.unwrap(), None);
}
