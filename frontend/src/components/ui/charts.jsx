"use client"
import {
  Chart as RechartsChart,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip as RechartsTooltip,
  Legend as RechartsLegend,
  Line as RechartsLine,
  Point as RechartsPoint,
} from "recharts"

export const Chart = RechartsChart
export const ChartContainer = ({ children, data, xField, yField, yDomain }) => (
  <Chart {...{ data, xField, yField, yDomain }}>
    <CartesianGrid strokeDasharray="3 3" />
    <XAxis dataKey={xField} />
    <YAxis domain={yDomain} />
    {children}
  </Chart>
)

export const ChartTooltip = ({ children }) => <RechartsTooltip>{children}</RechartsTooltip>
export const ChartTooltipContent = ({ payload, label, hideLabel }) => (
  <div className="bg-background p-2 border rounded shadow">
    {!hideLabel && <p className="font-medium">{label}</p>}
    {payload &&
      payload.map((item) => (
        <p key={item.dataKey} className="text-sm">
          <span style={{ color: item.color }}>{item.name || item.dataKey}:</span> {item.value}
        </p>
      ))}
  </div>
)

export const ChartLegend = ({ children }) => <RechartsLegend>{children}</RechartsLegend>
export const ChartLegendItem = ({ name, color }) => <RechartsLegend.Item name={name} type="line" stroke={color} />

export const ChartLine = ({ name, strokeWidth, dataKey, stroke, ...props }) => (
  <RechartsLine
    type="monotone"
    name={name}
    dataKey={dataKey || "value"}
    stroke={stroke || "#1976d2"}
    strokeWidth={strokeWidth || 2}
    {...props}
  />
)

export const ChartLinePoint = ({ name, dataKey, ...props }) => (
  <RechartsPoint dataKey={dataKey || "value"} name={name} {...props} />
)

export const ChartAxis = ({ position, children }) =>
  position === "bottom" ? <XAxis>{children}</XAxis> : <YAxis>{children}</YAxis>

export const ChartAxisLabel = ({ formatter, ...props }) => <XAxis.Label formatter={formatter} {...props} />

