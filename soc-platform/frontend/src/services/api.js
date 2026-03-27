import axios from 'axios';

const API_BASE_URL = 'http://localhost:5000';

export const fetchAlerts = async (limit = 100, token) => {
    try {
        const response = await axios.get(`${API_BASE_URL}/alerts`, { 
            params: { limit },
            headers: { 'Authorization': `Bearer ${token}` }
        });
        return response.data;
    } catch (error) {
        console.error("Error fetching alerts from backend:", error);
        throw error;
    }
};

export const fetchAgents = async (token) => {
    try {
        const response = await axios.get(`${API_BASE_URL}/agents`, { 
            headers: { 'Authorization': `Bearer ${token}` }
        });
        return response.data;
    } catch (error) {
        console.error("Error fetching agents from backend:", error);
        throw error;
    }
};

export const downloadReport = async (token) => {
    try {
        const response = await axios.get(`${API_BASE_URL}/report`, {
            params: { limit: 100 },
            headers: { 'Authorization': `Bearer ${token}` },
            responseType: 'blob'
        });
        const url = window.URL.createObjectURL(new Blob([response.data]));
        const link = document.createElement('a');
        link.href = url;
        link.setAttribute('download', 'SOC_Security_Report.pdf');
        document.body.appendChild(link);
        link.click();
        link.remove();
    } catch (error) {
        console.error("Error downloading report:", error);
        throw error;
    }
};
