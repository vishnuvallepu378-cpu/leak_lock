import { useEffect, useRef } from 'react';
import {
  BarController,
  BarElement,
  CategoryScale,
  Chart,
  Filler,
  Legend,
  LinearScale,
  LineController,
  LineElement,
  PointElement,
  Tooltip,
} from 'chart.js';

Chart.register(
  BarController,
  BarElement,
  CategoryScale,
  LinearScale,
  LineController,
  LineElement,
  PointElement,
  Filler,
  Tooltip,
  Legend
);

interface ActivityChartProps {
  data: Array<{
    day: string;
    total: number;
    allowed: number;
    blocked: number;
  }>;
}

export function DailyActivityChart({ data }: ActivityChartProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const chartRef = useRef<Chart | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    if (chartRef.current) {
      chartRef.current.destroy();
    }

    const labels = data.length > 0 ? data.map((d) => d.day.slice(5)) : ['Today'];
    const allowed = data.length > 0 ? data.map((d) => d.allowed) : [0];
    const blocked = data.length > 0 ? data.map((d) => d.blocked) : [0];

    chartRef.current = new Chart(canvas, {
      type: 'bar',
      data: {
        labels,
        datasets: [
          {
            label: 'Allowed (DP Executed)',
            data: allowed,
            backgroundColor: '#2563EB',
            borderRadius: 4,
            barPercentage: 0.6,
          },
          {
            label: 'Blocked (Leakage Policy)',
            data: blocked,
            backgroundColor: '#E11D48',
            borderRadius: 4,
            barPercentage: 0.6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            position: 'bottom',
            labels: {
              boxWidth: 10,
              boxHeight: 10,
              color: '#475569',
              font: { family: 'DM Sans, sans-serif', size: 12 },
            },
          },
        },
        scales: {
          x: {
            stacked: true,
            grid: { display: false },
            ticks: { color: '#64748B', font: { size: 11 } },
          },
          y: {
            stacked: true,
            beginAtZero: true,
            ticks: { stepSize: 1, color: '#64748B', font: { size: 11 } },
            grid: { color: '#F1F5F9' },
          },
        },
      },
    });

    return () => {
      chartRef.current?.destroy();
      chartRef.current = null;
    };
  }, [data]);

  return (
    <div className="h-64 w-full">
      <canvas ref={canvasRef} />
    </div>
  );
}

interface RiskTrendChartProps {
  data: Array<{
    id: number;
    riskScore: number;
    similarityScore: number;
  }>;
}

export function RiskTrendChart({ data }: RiskTrendChartProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const chartRef = useRef<Chart | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    if (chartRef.current) {
      chartRef.current.destroy();
    }

    const labels = data.length > 0 ? data.map((d) => `#${d.id}`) : ['—'];
    const risks = data.length > 0 ? data.map((d) => d.riskScore) : [0];
    const similarities = data.length > 0 ? data.map((d) => Math.round(d.similarityScore * 100)) : [0];

    chartRef.current = new Chart(canvas, {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'Leakage Risk Score (0-100)',
            data: risks,
            borderColor: '#D97706',
            backgroundColor: 'rgba(217, 119, 6, 0.08)',
            fill: true,
            tension: 0.3,
            pointRadius: 3,
            borderWidth: 2,
          },
          {
            label: 'Similarity Score (%)',
            data: similarities,
            borderColor: '#0EA5E9',
            backgroundColor: 'transparent',
            tension: 0.3,
            pointRadius: 3,
            borderDash: [4, 4],
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            position: 'bottom',
            labels: {
              boxWidth: 10,
              boxHeight: 10,
              color: '#475569',
              font: { family: 'DM Sans, sans-serif', size: 12 },
            },
          },
        },
        scales: {
          x: {
            grid: { display: false },
            ticks: { color: '#64748B', font: { size: 11 } },
          },
          y: {
            beginAtZero: true,
            max: 100,
            ticks: { color: '#64748B', font: { size: 11 } },
            grid: { color: '#F1F5F9' },
          },
        },
      },
    });

    return () => {
      chartRef.current?.destroy();
      chartRef.current = null;
    };
  }, [data]);

  return (
    <div className="h-64 w-full">
      <canvas ref={canvasRef} />
    </div>
  );
}
