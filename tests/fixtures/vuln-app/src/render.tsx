import OpenAI from "openai";
export const Answer = ({ html }: { html: string }) => <div className="shell" dangerouslySetInnerHTML={{ __html: html }} />;
const m = /language-(\w+)/.exec("x");
