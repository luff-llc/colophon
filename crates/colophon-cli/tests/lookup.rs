//! `colophon lookup books`: a catalogue answer read and ranked through the CLI's transport,
//! with nothing but the title and author in the request.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use colophon_cli::args;
use colophon_cli::commands::run;
use colophon_cli::host::Env;
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::v05::engine::exchange::Response;
use serde_json::json;
use std::cell::RefCell;
use std::rc::Rc;

struct Catalogue(Rc<RefCell<Vec<String>>>);
impl Transport for Catalogue {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        self.0.borrow_mut().push(req.url.clone());
        let body = json!({"docs": [
            {"key": "/works/OL1W", "title": "To Live", "author_name": ["Yu Hua"], "cover_i": 1},
            {"key": "/works/OL2W", "title": "活着", "author_name": ["余华"], "cover_i": 2, "isbn": ["9787506365437"], "first_publish_year": 1993},
        ]});
        Ok(Response {
            status: 200,
            headers: vec![],
            body: body.to_string().into_bytes(),
        })
    }
}

#[test]
fn lookup_books_ranks_the_chinese_edition_first() {
    std::env::remove_var("COLOPHON_GOOGLE_BOOKS_KEY");
    std::env::remove_var("COLOPHON_WEREAD_SEARCH");
    let sent = Rc::new(RefCell::new(Vec::new()));
    let dir = std::env::temp_dir().join(format!("colophon-lookup-{}", std::process::id()));
    let mut env = Env {
        root: dir,
        transport: Box::new(Catalogue(sent.clone())),
        clock: Box::new(|| 0),
        sleep: Box::new(|_| {}),
        diag: Box::new(|_| {}),
        confirm: None,
        answer: None,
        touch: Box::new(colophon_cli::touch::ThisComputer::default()),
    };
    let a = args::parse(
        &[
            "--json",
            "lookup",
            "books",
            "--title",
            "活着",
            "--author",
            "余华 著",
        ]
        .map(String::from),
    )
    .unwrap();
    let reply = run(&mut env, &a).unwrap();
    let editions = reply.value["editions"].as_array().unwrap();
    assert_eq!(editions[0]["ids"]["openlibrary"], "/works/OL2W");
    assert_eq!(editions[0]["confidence"], "likely");
    assert_eq!(editions[0]["covers"][0]["coverID"], 2);
    assert_eq!(reply.value["sources"], json!(["openlibrary"]));
    let sent = sent.borrow();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].starts_with(
        "https://openlibrary.org/search.json?title=%E6%B4%BB%E7%9D%80&author=%E4%BD%99%E5%8D%8E&"
    ));
}
