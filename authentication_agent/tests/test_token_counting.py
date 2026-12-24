"""Local tokenizer construction and conservative fallback require no network/model."""

from authentication_agent.llm import token_counting as T


def byte_alphabet():
    """The 256 GPT-2 byte-level characters: printable bytes as is, the rest from U+0100."""
    printable={*range(0x21,0x7f),*range(0xa1,0xad),*range(0xae,0x100)}
    return [chr(b) for b in sorted(printable)]+[chr(0x100+i) for i in range(256-len(printable))]


def metadata():
    return {"tokenizer.ggml.model":"gpt2","tokenizer.ggml.pre":"qwen2",
        "tokenizer.ggml.tokens":byte_alphabet()+["ab"],"tokenizer.ggml.merges":["a b"]}


def test_installed_bpe_vocab_and_merges_are_used_without_any_hub_access():
    tokenizer=T.from_metadata(metadata())
    assert len(tokenizer.encode("abc",add_special_tokens=False).ids)==2
    assert len(tokenizer.encode("123",add_special_tokens=False).ids)==3


def test_text_outside_ascii_is_counted_as_utf8_bytes():
    tokenizer=T.from_metadata(metadata())
    text="中文 🙂\n"
    assert len(tokenizer.encode(text,add_special_tokens=False).ids)==len(text.encode())


def test_unknown_or_malformed_tokenizer_metadata_is_not_used():
    assert T.from_metadata({}) is None
    m=metadata();m["tokenizer.ggml.merges"]=["invalid merge references"]
    assert T.from_metadata(m) is None


def test_fallback_remains_a_utf8_upper_bound_with_template_reserve(monkeypatch):
    monkeypatch.setattr(T,"installed_tokenizer",lambda *a:None)
    messages=[{"role":"user","content":"中文 🙂"}]
    assert T.input_upper_bound(messages,"http://127.0.0.1:1","missing")==len("中文 🙂".encode())+256
