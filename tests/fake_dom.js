"use strict";
// 테스트용 아주 작은 가짜 DOM. static/app.js 가 쓰는 만큼만 흉내 낸다 (tests/*_scenarios.js 가 함께 쓴다).
// innerHTML 같은 HTML 삽입 경로는 일부러 예외를 던진다 — 외부 값이 텍스트 말고 다른 길로 들어가면 테스트가 깨진다.
class Node {}
class Text extends Node {
  constructor(text) {
    super();
    this.data = String(text);
  }
  get textContent() {
    return this.data;
  }
}
const writes = { textContent: 0 }; // 문자열이 textContent/텍스트 노드 말고 다른 길로 들어가면 테스트가 알아챈다
class Element extends Node {
  constructor(tag) {
    super();
    this.tagName = tag.toUpperCase();
    this.attributes = {};
    this.childNodes = [];
    this.listeners = {};
    this.dataset = {};
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.className = "";
    this.value = "";
  }
  setAttribute(name, value) {
    this.attributes[name] = String(value);
    if (name === "disabled") this.disabled = true;
    if (name === "hidden") this.hidden = true;
    if (name === "id") registry[value] = this;
  }
  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null;
  }
  removeAttribute(name) {
    delete this.attributes[name];
  }
  append(...nodes) {
    for (const node of nodes) this.childNodes.push(node instanceof Node ? node : new Text(node));
  }
  replaceChildren(...nodes) {
    this.childNodes = [];
    this.append(...nodes);
  }
  remove() {}
  get children() {
    return this.childNodes.filter((node) => node instanceof Element);
  }
  get textContent() {
    return this.childNodes.map((node) => node.textContent).join("");
  }
  set textContent(value) {
    writes.textContent += 1;
    this.childNodes = [new Text(value)];
  }
  set innerHTML(value) {
    throw new Error("innerHTML 사용 금지");
  }
  set outerHTML(value) {
    throw new Error("outerHTML 사용 금지");
  }
  insertAdjacentHTML() {
    throw new Error("insertAdjacentHTML 사용 금지");
  }
  addEventListener(type, listener) {
    (this.listeners[type] = this.listeners[type] || []).push(listener);
  }
  dispatch(type, extra) {
    for (const listener of this.listeners[type] || []) listener(Object.assign({ target: this, preventDefault() {} }, extra || {}));
  }
  click() {
    if (!this.disabled) this.dispatch("click");
  }
  focus() {}
  scrollIntoView() {}
  querySelector(selector) {
    // 카드 안의 .card-body / .card-meta 처럼 같은 선택자는 늘 같은 노드를 돌려준다.
    this.queried = this.queried || {};
    return this.queried[selector] || (this.queried[selector] = new Element("div"));
  }
  querySelectorAll() {
    return [];
  }
}
const registry = {};
const byId = (id) => registry[id] || (registry[id] = new Element("div"));
const document = {
  body: new Element("body"),
  createElement: (tag) => new Element(tag),
  createTextNode: (text) => new Text(text),
  getElementById: byId,
  querySelector: () => ({ content: "test-token" }),
  querySelectorAll: () => [],
  addEventListener() {},
  execCommand: () => false,
};


module.exports = { Node, Text, Element, document, byId };
