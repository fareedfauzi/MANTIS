# Visualization Tools

Seven editors for diagrams, maps, charts and text. They run in your browser and send nothing to other services.

Open **Specialized Tools > Visualization Tools**.

## Diagram

For infrastructure, attack paths and relations between indicators.

![Diagram](../screenshots/visualization/diagram.jpg)

Drag a shape onto the canvas or click it. **Properties** changes the selected node, connection or zone.

## Flow Chart

For steps and decisions, such as an intrusion or a response process.

![Flow Chart](../screenshots/visualization/flow-chart.jpg)

## Mindmap

For hypotheses and notes around one topic.

![Mindmap with a built-in example](../screenshots/visualization/mindmap.jpg)

## Map Chart

Colors countries by a value. Enter the values, or load a CSV file.

![Map Chart](../screenshots/visualization/map-chart.jpg)

## Chart Creator

Bar, line, pie and other charts from a small table. CSV files can be imported.

![Chart Creator](../screenshots/visualization/chart-creator.jpg)

## Mermaid Viewer

Shows a diagram from [Mermaid](https://mermaid.js.org/) text and exports it as SVG. Errors in the text are shown instead of the diagram. Example:

```text
flowchart LR
  A[Phishing email] --> B[Document]
  B --> C[Download from 192.0.2.10]
```

## Markdown Viewer

Writes and previews Markdown, for example a report. **Download Markdown** and **Save as PDF** export it.

![Markdown Viewer](../screenshots/visualization/markdown-viewer.jpg)

## Save and export

- **Save** or **Ctrl+S** saves to the MANTIS Workspace. **Workspace** opens saved documents and links them to a [case](case-manager.md).
- **Export** offers PNG, SVG and a project file, depending on the editor.
- **Focus** hides the rest of MANTIS. **Esc** ends it.
- **Fit** shows the whole drawing.

The templates contain invented examples. Replace all their values before you share a drawing.
