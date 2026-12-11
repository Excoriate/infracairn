import type { ReactNode } from "react"
import { ExpressionView, Message, SourceRef, Status } from "./components"
import type { Contract, Input, Output, Release, Rule, ValueType } from "./model"

function shortType(type?: ValueType): string {
  if (!type) return "Unknown shape"
  if (type.element) return `${type.kind}(${shortType(type.element)})`
  if (type.elements) return `${type.kind}(${type.elements.map(shortType).join(", ")})`
  return type.kind
}

function Shape({ type }: { type: ValueType }) {
  if (type.element) return <Shape type={type.element} />
  if (type.attributes?.length) return <dl className="shape">
    {type.attributes.map((attribute) => <div key={attribute.name}>
      <dt><code>{attribute.name}</code><span>{shortType(attribute.type)} · {attribute.optional ? "optional" : "required"}</span></dt>
      <dd>{attribute.default && <><span className="quiet-label">Default </span><ExpressionView expression={attribute.default} /></>}<Shape type={attribute.type} /></dd>
    </div>)}
  </dl>
  if (type.elements?.length) return <ol className="shape shape--positions">
    {type.elements.map((value, index) => <li key={index}><code>{shortType(value)}</code><Shape type={value} /></li>)}
  </ol>
  return null
}

function Section({ title, children, id }: { title: string; children: ReactNode; id: string }) {
  return <section className="contract-section" aria-labelledby={id}><h3 id={id}>{title}</h3>{children}</section>
}

function Rules({ rules, manifest, label }: { rules?: Rule[]; manifest: Release["manifest"]; label: string }) {
  return rules?.length ? <div className="contract-rules"><h4>{label}</h4>
    <ul>{rules.map((rule, index) => <li key={index}><ExpressionView expression={rule.condition} /><ExpressionView expression={rule.message} /><SourceRef source={rule.source} manifest={manifest} /></li>)}</ul>
  </div> : null
}

function InputRecord({ item, manifest }: { item: Input; manifest: Release["manifest"] }) {
  return <details className="contract-record">
    <summary><code>{item.name}</code><span><code>{shortType(item.type)}</code><span>{item.required ? "Required" : "Optional"}</span></span></summary>
    <div className="contract-record__body">
      {item.description && <p>{item.description}</p>}
      <div className="inline-status"><Status>{item.nullable ? "Accepts null" : "Non-null"}</Status>{item.sensitive && <Status>Marked sensitive</Status>}{item.ephemeral && <Status>Ephemeral</Status>}{item.constant && <Status>Constant</Status>}</div>
      {item.deprecated && <p className="notice">{item.deprecated}</p>}
      <p className="field-note"><strong>Default </strong>{item.sensitive ? <span>Redacted</span> : <ExpressionView expression={item.default} />}</p>
      {!item.sensitive && <Shape type={item.type} />}
      {!item.sensitive && <Rules label="Validation" rules={item.validations} manifest={manifest} />}
      {item.uses?.length ? <div className="contract-rules"><h4>Read by</h4><ul>{item.uses.map((use, index) => <li key={index}><code>{use.consumer}</code><SourceRef source={use.reference.source} manifest={manifest} /></li>)}</ul></div> : null}
      <SourceRef source={item.source} manifest={manifest} />
    </div>
  </details>
}

function OutputRecord({ item, manifest }: { item: Output; manifest: Release["manifest"] }) {
  return <details className="contract-record">
    <summary><code>{item.name}</code><span><code>{shortType(item.type)}</code><span>{item.type_evidence ?? "Unknown"}</span></span></summary>
    <div className="contract-record__body">
      {item.description && <p>{item.description}</p>}
      {item.deprecated && <p className="notice">{item.deprecated}</p>}
      <div className="inline-status">{item.sensitive && <Status>Marked sensitive</Status>}{item.ephemeral && <Status>Ephemeral</Status>}</div>
      {!item.sensitive && item.type && <Shape type={item.type} />}
      <p className="field-note"><strong>Value </strong>{item.sensitive ? <span>Redacted</span> : <ExpressionView expression={item.value} />}</p>
      {!item.sensitive && <Rules label="Preconditions" rules={item.preconditions} manifest={manifest} />}
      <SourceRef source={item.source} manifest={manifest} />
    </div>
  </details>
}

function Dependencies({ contract, manifest }: { contract: Contract; manifest: Release["manifest"] }) {
  return <dl className="reference-list">
    {contract.engine_requirements?.map((row, i) => <div key={`engine-${i}`}><dt>Engine constraint</dt><dd><ExpressionView expression={row.constraint} /><SourceRef source={row.constraint.source} manifest={manifest} /></dd></div>)}
    {contract.providers?.map((row) => <div key={row.name}><dt><code>{row.address ?? row.name}</code><small>Provider · {row.address_evidence}</small></dt><dd>
      <ExpressionView expression={row.version} />{row.aliases?.length ? <span>Aliases <code>{row.aliases.map((alias) => alias.address).join(", ")}</code></span> : null}
      {row.terraform_address && row.opentofu_address && row.terraform_address !== row.opentofu_address && <span>Terraform <code>{row.terraform_address}</code><br />OpenTofu <code>{row.opentofu_address}</code></span>}
      <SourceRef source={row.source} manifest={manifest} />
    </dd></div>)}
    {contract.module_calls?.map((row) => <div key={`module-${row.name}`}><dt><code>{row.name}</code><small>Module call</small></dt><dd>
      <ExpressionView expression={row.address} /><ExpressionView expression={row.version} /><SourceRef source={row.source} manifest={manifest} />
    </dd></div>)}
    {contract.provider_configurations?.map((row) => <div key={`configuration-${row.name}.${row.alias}`}><dt><code>{row.name}{row.alias && `.${row.alias}`}</code><small>Provider configuration</small></dt><dd>
      <SourceRef source={row.source} manifest={manifest} />
    </dd></div>)}
  </dl>
}

export function ModuleContract({ release }: { release: Release }) {
  const { manifest } = release
  const contract = manifest.contract
  if (!contract) return <Message title="Module contract unavailable"><p>This version does not have a generated contract.</p></Message>
  return <section className="contract-page">
    <div className="section-lead"><h2>Module contract</h2><p>Declarations and source locations extracted from this release. Inferred and unknown fields carry their own evidence.</p></div>
    <Section title="Inputs" id="contract-inputs">{contract.inputs?.length ? contract.inputs.map((item) => <InputRecord key={item.name} item={item} manifest={manifest} />) : <p className="muted">No input declarations found.</p>}</Section>
    <Section title="Outputs" id="contract-outputs">{contract.outputs?.length ? contract.outputs.map((item) => <OutputRecord key={item.name} item={item} manifest={manifest} />) : <p className="muted">No output declarations found.</p>}</Section>
    <Section title="Dependencies and engine" id="contract-dependencies">
      {[contract.providers, contract.module_calls, contract.engine_requirements, contract.provider_configurations].some((list) => list?.length)
        ? <Dependencies contract={contract} manifest={manifest} />
        : <p className="muted">No dependency or engine declarations found.</p>}
    </Section>
    <Section title="Resources and state" id="contract-state">
      {Boolean(contract.resources?.length || contract.moves?.length || contract.indicators?.length)
        ? <dl className="reference-list">
          {contract.resources?.map((row) => <div key={row.address}><dt><code>{row.address}</code><small>{row.mode}</small></dt><dd>
            {row.provider && <code>{row.provider.address}</code>}
            {row.count && <span>Count <ExpressionView expression={row.count} /></span>}
            {row.for_each && <span>For each <ExpressionView expression={row.for_each} /></span>}
            <SourceRef source={row.source} manifest={manifest} />
          </dd></div>)}
          {contract.moves?.map((row) => <div key={row.from.address}><dt><code>{row.from.address}</code><small>State move</small></dt><dd><code>{row.to.address}</code><SourceRef source={row.source} manifest={manifest} /></dd></div>)}
          {contract.indicators?.map((row, i) => <div key={i}><dt><code>{row.subject}</code><small>{row.kind}</small></dt><dd><SourceRef source={row.source} manifest={manifest} /></dd></div>)}
        </dl>
        : <p className="muted">No resource, state-move, or scoped indicator declarations found.</p>}
    </Section>
    {contract.coverage && <Section title="Coverage" id="contract-coverage">
      <p>{contract.coverage.scope}</p>
      {contract.coverage.files?.length ? <details className="coverage-files"><summary>Analyzed files</summary><ul>{contract.coverage.files.map((file) => <li key={file}><code>{file}</code></li>)}</ul></details> : null}
      {contract.coverage.limitations?.length ? <ul>{contract.coverage.limitations.map((limit) => <li key={limit}>{limit}</li>)}</ul> : null}
    </Section>}
  </section>
}
