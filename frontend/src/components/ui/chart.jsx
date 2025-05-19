import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer
} from 'recharts';

export const ChartContainer = ({ children, data, xField, yField, yDomain }) => (
  <ResponsiveContainer width="100%" height="100%">
    <LineChart data={data}>
      <CartesianGrid strokeDasharray="3 3" />
      <XAxis dataKey={xField} />
      <YAxis domain={yDomain} />
      {children}
    </LineChart>
  </ResponsiveContainer>
)

export const Chart = ({ children }) => <>{children}</>
export const ChartLine = ({ name, ...props }) => <Line type="monotone" dataKey="value" stroke="#1976d2" {...props} />
export const ChartLinePoint = () => null
export const ChartAxis = ({ children }) => <>{children}</>
export const ChartAxisLabel = ({ formatter }) => null
export const ChartTooltip = () => <Tooltip />
export const ChartTooltipContent = () => null
export const ChartLegend = () => <Legend />
export const ChartLegendItem = () => null 