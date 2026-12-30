// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

mod common;

use openshell_core::proto::{
    GetSandboxLogsRequest, GetSandboxLogsResponse, SandboxLogLine, SandboxStreamEvent,
    SandboxStreamWarning, WatchSandboxRequest, sandbox_stream_event::Payload,
};
use openshell_server::test_support::grpc::open_shell_server::{OpenShell, OpenShellServer};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status, transport::Server};

struct LogGateway;

fn retained_log() -> SandboxLogLine {
    SandboxLogLine {
        source: "sandbox\u{85}".into(),
        level: "OCSF\u{7f}".into(),
        target: "policy\u{9c}".into(),
        message: "proposed /bin/\u{1b}]52;c;b3BlbnNoZWxsLXRlc3Q=\u{7}\nfor review".into(),
        fields: [("binary\u{2028}".into(), "/bin/café\u{202e}".into())].into(),
        ..Default::default()
    }
}

#[tonic::async_trait]
impl OpenShell for LogGateway {
    async fn get_sandbox_logs(
        &self,
        _: Request<GetSandboxLogsRequest>,
    ) -> Result<Response<GetSandboxLogsResponse>, Status> {
        Ok(Response::new(GetSandboxLogsResponse {
            logs: vec![retained_log()],
            buffer_total: 1,
        }))
    }

    async fn watch_sandbox(
        &self,
        request: Request<WatchSandboxRequest>,
    ) -> Result<Response<tonic::codegen::BoxStream<SandboxStreamEvent>>, Status> {
        let request = request.into_inner();
        if !request.follow_logs || request.log_tail_lines != 1 {
            return Err(Status::invalid_argument("expected one retained log"));
        }
        let events = [
            Payload::Log(retained_log()),
            Payload::Warning(SandboxStreamWarning {
                message: "gap\u{9d}52;c;b3BlbnNoZWxsLXRlc3Q=\u{9c}".into(),
            }),
        ];
        Ok(Response::new(Box::pin(tokio_stream::iter(events.map(
            |payload| {
                Ok(SandboxStreamEvent {
                    payload: Some(payload),
                    ..Default::default()
                })
            },
        )))))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn log_history_and_follow_replay_escape_each_field_in_redirected_text_output() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(
        Server::builder()
            .add_service(OpenShellServer::new(LogGateway))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );

    let args = [
        "--gateway",
        "test",
        "--gateway-endpoint",
        &endpoint,
        "--color",
        "never",
        "logs",
        "dev",
        "-n",
        "1",
    ];
    let history = common::run_isolated(&args);
    let mut follow_args = args.to_vec();
    follow_args.push("--tail");
    let follow = common::run_isolated(&follow_args);
    server.abort();

    let expected = concat!(
        r"[0.000] [sandbox\u{85}] [OCSF\u{7f}] [policy\u{9c}] ",
        r"proposed /bin/\u{1b}]52;c;b3BlbnNoZWxsLXRlc3Q=\u{7}\nfor review ",
        "binary\\u{2028}=/bin/café\\u{202e}",
        "\n",
    );
    assert_eq!(history.code, 0);
    assert_eq!(follow.code, 0);
    assert!(
        history.stdout == expected,
        "history log was not safely rendered"
    );
    assert!(
        follow.stdout == expected,
        "replayed log was not safely rendered"
    );
    assert!(
        follow
            .combined
            .ends_with("Warning: gap\\u{9d}52;c;b3BlbnNoZWxsLXRlc3Q=\\u{9c}\n"),
        "stream warning was not safely rendered",
    );
}
