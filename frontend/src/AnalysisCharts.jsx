import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";


const CHART_COLORS = {
  INFO: "#42b8ff",
  ERROR: "#ff657a",
  CRITICAL: "#d93a52",
  WARNING: "#f5b942",
};

const TOOLTIP_STYLE = {
  background: "#172234",
  border: "1px solid #34445d",
  borderRadius: "8px",
  color: "#ffffff",
};

function AnalysisCharts({ severityData, anomalyData }) {
  return (
    <section className="content-grid analytics-grid">
      <div className="panel">
        <div className="panel-heading">
          <div>
            <h3>Log Severity Distribution</h3>
            <p>Breakdown of processed log records</p>
          </div>
        </div>
        <div className="chart-container">
          {severityData.length > 0 ? (
            <ResponsiveContainer width="100%" height={280}>
              <PieChart>
                <Pie
                  data={severityData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  outerRadius={95}
                  innerRadius={55}
                  paddingAngle={4}
                  label
                >
                  {severityData.map((entry) => (
                    <Cell
                      key={entry.name}
                      fill={CHART_COLORS[entry.name] || "#9b8cff"}
                    />
                  ))}
                </Pie>
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <div className="empty-state">No severity data available.</div>
          )}
        </div>
      </div>
      <div className="panel">
        <div className="panel-heading">
          <div>
            <h3>Anomaly Distribution</h3>
            <p>Isolation Forest predictions</p>
          </div>
        </div>
        <div className="chart-container">
          <ResponsiveContainer width="100%" height={280}>
            <BarChart data={anomalyData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#29384d" />
              <XAxis dataKey="name" stroke="#9aabc0" />
              <YAxis stroke="#9aabc0" allowDecimals={false} />
              <Tooltip contentStyle={TOOLTIP_STYLE} />
              <Legend />
              <Bar
                dataKey="count"
                name="Log Records"
                fill="#42b8ff"
                radius={[7, 7, 0, 0]}
              />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </section>
  );
}

export default AnalysisCharts;
